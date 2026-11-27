#![forbid(unsafe_code)]

pub mod bao_io;
pub mod bench_bao;
pub mod bench_blobs;
pub mod iroh_lan;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Secret wrapper that guarantees accidental `{:?}` logging never emits raw bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.0.len())
    }
}

/// Compact DropSite Connection Ticket (endpoint identity + direct addresses + version).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionTicket {
    pub version: u16,
    pub endpoint_id_hex: String,
    pub direct_addrs: Vec<SocketAddr>,
}

/// Encode to CBOR (strictly bounded).
pub fn encode_cbor_bounded<T: Serialize>(value: &T, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).context("cbor encode")?;
    if out.len() > max_bytes {
        bail!("encoded cbor exceeds bound ({} > {})", out.len(), max_bytes);
    }
    Ok(out)
}

/// Decode CBOR enforcing hard pre-parse byte length bound.
pub fn decode_cbor_bounded<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T> {
    if bytes.len() > max_bytes {
        bail!("incoming cbor exceeds bound ({} > {})", bytes.len(), max_bytes);
    }
    let val = ciborium::from_reader(bytes).context("cbor decode")?;
    Ok(val)
}

/// Read process peak resident set size (`VmHWM`) in KiB on Linux.
pub fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Read process total CPU time (user + sys) in milliseconds on Linux.
pub fn process_cpu_ms() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let rparen = stat.rfind(')')?;
    let fields: Vec<&str> = stat[rparen + 2..].split_whitespace().collect();
    // utime is field 14 overall -> index 11 after state (index 0)
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    // Linux USER_HZ is standard 100 ticks/sec -> 10 ms per tick.
    Some((utime + stime) * 10)
}

/// Inspect Linux `/proc/self/net/{tcp,tcp6,udp,udp6}` and return any non-local remote peers
/// currently connected by sockets in this network namespace.
pub fn active_external_remotes() -> Result<Vec<String>> {
    let mut external = Vec::new();
    for proto in ["tcp", "udp"] {
        let path = format!("/proc/self/net/{proto}");
        if let Ok(content) = std::fs::read_to_string(&path) {
            for line in content.lines().skip(1) {
                if let Some((ip, port)) = parse_proc_v4_remote(line)
                    && port != 0
                    && !is_local_ip(IpAddr::V4(ip))
                {
                    external.push(format!("{proto}://{ip}:{port}"));
                }
            }
        }
    }
    for proto in ["tcp6", "udp6"] {
        let path = format!("/proc/self/net/{proto}");
        if let Ok(content) = std::fs::read_to_string(&path) {
            for line in content.lines().skip(1) {
                if let Some((ip, port)) = parse_proc_v6_remote(line)
                    && port != 0
                    && !is_local_ip(IpAddr::V6(ip))
                {
                    external.push(format!("{proto}://[{ip}]:{port}"));
                }
            }
        }
    }
    Ok(external)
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
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || v6.is_multicast()
                || v6.is_unspecified()
        }
    }
}

fn parse_proc_v4_remote(line: &str) -> Option<(Ipv4Addr, u16)> {
    let remote = line.split_whitespace().nth(2)?;
    let (ip_hex, port_hex) = remote.split_once(':')?;
    let ip_u32 = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((Ipv4Addr::from(ip_u32.swap_bytes()), port))
}

fn parse_proc_v6_remote(line: &str) -> Option<(Ipv6Addr, u16)> {
    let remote = line.split_whitespace().nth(2)?;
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
    Some((Ipv6Addr::from(octets), port))
}
