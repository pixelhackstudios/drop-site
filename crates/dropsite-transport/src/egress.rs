#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::TransportError;

/// Explicit result of process-attributed egress observation (`INV-NET-02`).
/// Never collapses unsupported platforms or procfs read failures into an empty verified list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressObservation {
    /// Linux `/proc/self/fd` + `/proc/self/net/*` periodic socket snapshot.
    /// Limitation: cannot prove absence of unconnected single-shot UDP datagrams between samples.
    LinuxSocketSnapshot {
        samples_taken: usize,
        external_remotes: Vec<String>,
    },
    /// Measurement unavailable on this OS; must be reported explicitly as unverified.
    Unsupported {
        platform: &'static str,
        reason: &'static str,
    },
}

impl EgressObservation {
    pub fn is_verified_clean(&self) -> bool {
        matches!(
            self,
            Self::LinuxSocketSnapshot {
                samples_taken,
                external_remotes,
            } if *samples_taken > 0 && external_remotes.is_empty()
        )
    }
}

type MonitorTask = tokio::task::JoinHandle<Result<(usize, Vec<String>), TransportError>>;

pub struct EgressMonitor {
    stop: Arc<AtomicBool>,
    handle: Option<MonitorTask>,
}

impl EgressMonitor {
    pub fn start(poll_interval: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        #[cfg(target_os = "linux")]
        let handle = {
            let flag = stop.clone();
            Some(tokio::spawn(async move {
                let mut samples = 0usize;
                let mut seen = BTreeSet::new();
                loop {
                    for remote in sample_linux_external_remotes()? {
                        seen.insert(remote);
                    }
                    samples += 1;
                    if flag.load(Ordering::Relaxed) {
                        break;
                    }
                    tokio::time::sleep(poll_interval).await;
                }
                Ok((samples, seen.into_iter().collect()))
            }))
        };
        #[cfg(not(target_os = "linux"))]
        let handle = {
            let _ = poll_interval;
            None
        };
        Self { stop, handle }
    }

    pub async fn finish(mut self) -> Result<EgressObservation, TransportError> {
        self.stop.store(true, Ordering::Relaxed);
        match self.handle.take() {
            Some(h) => {
                let (samples_taken, external_remotes) = h
                    .await
                    .map_err(|e| TransportError::Egress(format!("monitor join: {e}")))??;
                Ok(EgressObservation::LinuxSocketSnapshot {
                    samples_taken,
                    external_remotes,
                })
            }
            None => Ok(EgressObservation::Unsupported {
                platform: std::env::consts::OS,
                reason: "procfs /proc/self/fd + /proc/self/net/* attribution is Linux-only",
            }),
        }
    }
}

#[cfg(target_os = "linux")]
pub fn owned_socket_inodes() -> Result<HashSet<u64>, TransportError> {
    let mut inodes = HashSet::new();
    let entries = std::fs::read_dir("/proc/self/fd")
        .map_err(|e| TransportError::Egress(format!("read /proc/self/fd: {e}")))?;
    for entry in entries.flatten() {
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        if let Some(s) = target.to_str()
            && let Some(inner) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
            && let Ok(inode) = inner.parse::<u64>()
            && inode != 0
        {
            inodes.insert(inode);
        }
    }
    Ok(inodes)
}

#[cfg(target_os = "linux")]
fn sample_linux_external_remotes() -> Result<Vec<String>, TransportError> {
    let owned = owned_socket_inodes()?;
    let mut v4_owned = Vec::new();
    for proto in ["tcp", "udp"] {
        let path = format!("/proc/self/net/{proto}");
        let content = std::fs::read_to_string(&path)
            .map_err(|e| TransportError::Egress(format!("read {path}: {e}")))?;
        v4_owned.push((proto, content));
    }
    let mut v6_owned = Vec::new();
    for proto in ["tcp6", "udp6"] {
        let path = format!("/proc/self/net/{proto}");
        match std::fs::read_to_string(&path) {
            Ok(content) => v6_owned.push((proto, content)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(TransportError::Egress(format!("read {path}: {e}"))),
        }
    }
    let v4_refs: Vec<(&str, &str)> = v4_owned.iter().map(|(p, c)| (*p, c.as_str())).collect();
    let v6_refs: Vec<(&str, &str)> = v6_owned.iter().map(|(p, c)| (*p, c.as_str())).collect();
    Ok(filter_external_remotes_for_inodes(
        &v4_refs, &v6_refs, &owned,
    ))
}

pub fn filter_external_remotes_for_inodes(
    v4_tables: &[(&str, &str)],
    v6_tables: &[(&str, &str)],
    owned_inodes: &HashSet<u64>,
) -> Vec<String> {
    let mut external = Vec::new();
    for &(proto, content) in v4_tables {
        for line in content.lines().skip(1) {
            if let Some((ip, port, inode)) = parse_proc_v4_entry(line)
                && owned_inodes.contains(&inode)
                && port != 0
                && !is_local_ip(IpAddr::V4(ip))
            {
                external.push(format!("{proto}://{ip}:{port}"));
            }
        }
    }
    for &(proto, content) in v6_tables {
        for line in content.lines().skip(1) {
            if let Some((ip, port, inode)) = parse_proc_v6_entry(line)
                && owned_inodes.contains(&inode)
                && port != 0
                && !is_local_ip(IpAddr::V6(ip))
            {
                external.push(format!("{proto}://[{ip}]:{port}"));
            }
        }
    }
    external
}

fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_local_ip(IpAddr::V4(mapped));
            }
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || v6.is_multicast()
                || v6.is_unspecified()
        }
    }
}

fn parse_proc_v4_entry(line: &str) -> Option<(Ipv4Addr, u16, u64)> {
    let mut cols = line.split_whitespace();
    let remote = cols.nth(2)?;
    let inode: u64 = cols.nth(6)?.parse().ok()?;
    let (ip_hex, port_hex) = remote.split_once(':')?;
    let ip_u32 = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((Ipv4Addr::from(ip_u32.swap_bytes()), port, inode))
}

fn parse_proc_v6_entry(line: &str) -> Option<(Ipv6Addr, u16, u64)> {
    let mut cols = line.split_whitespace();
    let remote = cols.nth(2)?;
    let inode: u64 = cols.nth(6)?.parse().ok()?;
    let (ip_hex, port_hex) = remote.split_once(':')?;
    if ip_hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for chunk in 0..4 {
        let word = u32::from_str_radix(&ip_hex[chunk * 8..(chunk + 1) * 8], 16).ok()?;
        octets[chunk * 4..chunk * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((Ipv6Addr::from(octets), port, inode))
}
