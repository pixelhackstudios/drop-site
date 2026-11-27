#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;

/// Explicit result of process-attributed egress observation.
///
/// Never collapses unsupported platforms into an empty verified list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressObservation {
    /// Linux `/proc/self/fd` + `/proc/self/net/*` periodic socket snapshot.
    ///
    /// **Known observability boundary:** Catches open TCP/connected-UDP sockets owned by this
    /// process across sampling ticks, but cannot prove absence of transient unconnected UDP
    /// datagrams sent between samples (which require packet capture, eBPF, or netns counters).
    LinuxSocketSnapshot {
        samples_taken: usize,
        external_remotes: Vec<String>,
    },
    /// Measurement mechanism is unavailable on this OS and must be reported as unverified.
    Unsupported {
        platform: &'static str,
        reason: &'static str,
    },
}

impl EgressObservation {
    /// True only when the platform actually performed at least one socket snapshot and observed
    /// zero external remotes. Always `false` for `Unsupported`.
    pub fn is_verified_clean(&self) -> bool {
        matches!(
            self,
            Self::LinuxSocketSnapshot {
                samples_taken,
                external_remotes,
            } if *samples_taken > 0 && external_remotes.is_empty()
        )
    }

    pub fn external_remotes(&self) -> &[String] {
        match self {
            Self::LinuxSocketSnapshot { external_remotes, .. } => external_remotes,
            Self::Unsupported { .. } => &[],
        }
    }
}

type MonitorHandle = tokio::task::JoinHandle<Result<(usize, Vec<String>)>>;

/// Lifecycle monitor that periodically samples process-owned sockets during a run.
pub struct EgressMonitor {
    stop: Arc<AtomicBool>,
    handle: Option<MonitorHandle>,
}

impl EgressMonitor {
    pub fn start(poll_interval: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        #[cfg(target_os = "linux")]
        let handle = {
            let stop_flag = stop.clone();
            Some(tokio::spawn(async move {
                let mut samples = 0usize;
                let mut seen = BTreeSet::new();
                loop {
                    for remote in sample_linux_external_remotes()? {
                        seen.insert(remote);
                    }
                    samples += 1;
                    if stop_flag.load(Ordering::Relaxed) {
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

    pub async fn finish(mut self) -> Result<EgressObservation> {
        self.stop.store(true, Ordering::Relaxed);
        match self.handle.take() {
            Some(h) => {
                let (samples_taken, external_remotes) = h.await??;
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

/// Point-in-time egress observation for the current process.
pub fn observe_active_external_remotes() -> Result<EgressObservation> {
    #[cfg(target_os = "linux")]
    {
        Ok(EgressObservation::LinuxSocketSnapshot {
            samples_taken: 1,
            external_remotes: sample_linux_external_remotes()?,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(EgressObservation::Unsupported {
            platform: std::env::consts::OS,
            reason: "procfs /proc/self/fd + /proc/self/net/* attribution is Linux-only",
        })
    }
}

#[cfg(target_os = "linux")]
pub fn owned_socket_inodes() -> Result<HashSet<u64>> {
    let mut inodes = HashSet::new();
    let entries = std::fs::read_dir("/proc/self/fd").context("read /proc/self/fd")?;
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
fn sample_linux_external_remotes() -> Result<Vec<String>> {
    let owned = owned_socket_inodes()?;
    let mut v4_owned = Vec::new();
    for proto in ["tcp", "udp"] {
        let path = format!("/proc/self/net/{proto}");
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read mandatory procfs socket table {path}"))?;
        v4_owned.push((proto, content));
    }
    let mut v6_owned = Vec::new();
    for proto in ["tcp6", "udp6"] {
        let path = format!("/proc/self/net/{proto}");
        match std::fs::read_to_string(&path) {
            Ok(content) => v6_owned.push((proto, content)),
            // Only tolerate ENOENT for IPv6 tables on IPv6-disabled kernels; all other errors fail explicitly.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to read procfs socket table {path}"));
            }
        }
    }
    let v4_refs: Vec<(&str, &str)> = v4_owned.iter().map(|(p, c)| (*p, c.as_str())).collect();
    let v6_refs: Vec<(&str, &str)> = v6_owned.iter().map(|(p, c)| (*p, c.as_str())).collect();
    Ok(filter_external_remotes_for_inodes(&v4_refs, &v6_refs, &owned))
}

/// Parse `/proc/self/net/*` tables and return non-local remote peers whose socket inode is in `owned_inodes`.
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
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_local_ip(IpAddr::V4(mapped_v4));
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
        let le = word.to_le_bytes();
        octets[chunk * 4..chunk * 4 + 4].copy_from_slice(&le);
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((Ipv6Addr::from(octets), port, inode))
}
