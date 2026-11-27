#![forbid(unsafe_code)]

pub mod bao_io;
pub mod bench_bao;
pub mod bench_blobs;
pub mod egress;
pub mod iroh_lan;

pub use egress::{EgressMonitor, EgressObservation, observe_active_external_remotes};

use std::fmt;
use std::net::SocketAddr;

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
