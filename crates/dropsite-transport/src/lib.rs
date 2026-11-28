#![forbid(unsafe_code)]

//! DropSite transport and local discovery abstraction seam.
//!
//! No third-party transport types (`iroh::*`, `quinn::*`) appear in the public API.

pub mod egress;
mod iroh_adapter;
mod iroh_conn;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use egress::{EgressMonitor, EgressObservation};
pub use iroh_adapter::{IrohEndpoint, IrohIncoming};
pub use iroh_conn::{IrohConnection, IrohRecvStream, IrohSendStream};

pub const TICKET_PREFIX: &str = "ds1:";
pub const MAX_TICKET_BYTES: usize = 2048;
pub const MAX_DISCOVERED_PEERS: usize = 128;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("transport bind error: {0}")]
    Bind(String),
    #[error("connection error: {0}")]
    Connect(String),
    #[error("stream error: {0}")]
    Stream(String),
    #[error("TLS keying material export failed: {0}")]
    KeyExport(String),
    #[error("invalid connection ticket: {0}")]
    InvalidTicket(String),
    #[error("discovery error: {0}")]
    Discovery(String),
    #[error("egress audit error: {0}")]
    Egress(String),
}

/// Authenticated transport-layer peer identity (32-byte Ed25519 key from QUIC/TLS).
/// Distinct from DropSite's application `DeviceId` until bound by `IdentityHandshake`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TransportPrincipal(#[serde(with = "serde_bytes")] pub [u8; 32]);

impl TransportPrincipal {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..6])
    }
}

impl fmt::Debug for TransportPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransportPrincipal({})", self.short_hex())
    }
}

/// Compact DropSite Connection Ticket (`ds1:<base64url-cbor>`) encoding transport principal
/// and direct socket address hints for manual connections when multicast discovery is unavailable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionTicket {
    pub version: u16,
    pub principal: TransportPrincipal,
    pub direct_addrs: Vec<SocketAddr>,
}

impl ConnectionTicket {
    pub fn encode_string(&self) -> Result<String, TransportError> {
        let mut raw = Vec::new();
        ciborium::into_writer(self, &mut raw)
            .map_err(|e| TransportError::InvalidTicket(e.to_string()))?;
        if raw.len() > MAX_TICKET_BYTES {
            return Err(TransportError::InvalidTicket(
                "ticket exceeds size bound".into(),
            ));
        }
        Ok(format!("{TICKET_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw)))
    }

    pub fn decode_string(s: &str) -> Result<Self, TransportError> {
        let trimmed = s.trim();
        let body = trimmed
            .strip_prefix(TICKET_PREFIX)
            .ok_or_else(|| TransportError::InvalidTicket("missing `ds1:` prefix".into()))?;
        let raw = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|e| TransportError::InvalidTicket(format!("base64 decode: {e}")))?;
        if raw.len() > MAX_TICKET_BYTES {
            return Err(TransportError::InvalidTicket(
                "ticket exceeds size bound".into(),
            ));
        }
        let ticket: Self = ciborium::from_reader(raw.as_slice())
            .map_err(|e| TransportError::InvalidTicket(format!("cbor decode: {e}")))?;
        if ticket.version != 1 {
            return Err(TransportError::InvalidTicket(format!(
                "unsupported ticket version {}",
                ticket.version
            )));
        }
        if ticket.direct_addrs.is_empty() || ticket.direct_addrs.len() > 16 {
            return Err(TransportError::InvalidTicket(
                "ticket must contain 1..=16 direct addresses".into(),
            ));
        }
        Ok(ticket)
    }
}

/// Interface classification policy for LAN-only discovery (`INV-NET-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfacePolicy {
    /// Local private/link-local addresses only (excludes public WAN and unconfigured overlays).
    LanOnly,
    /// Loopback only (for isolated local integration tests).
    LoopbackOnly,
}

impl InterfacePolicy {
    pub fn permits_addr(self, ip: IpAddr) -> bool {
        match self {
            Self::LoopbackOnly => ip.is_loopback(),
            Self::LanOnly => match ip {
                IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
                IpAddr::V6(v6) => {
                    v6.is_loopback() || v6.is_unicast_link_local() || v6.is_unique_local()
                }
            },
        }
    }
}

/// Untrusted local discovery announcement (`INV-SEC-01`: routing hint only, never identity/trust).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAnnouncement {
    pub principal: TransportPrincipal,
    pub direct_addrs: Vec<SocketAddr>,
    pub user_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    Discovered(PeerAnnouncement),
    Expired(TransportPrincipal),
}

/// Configuration for binding a LAN-only DropSite transport endpoint.
#[derive(Debug, Clone)]
pub struct LanTransportConfig {
    pub alpn: Vec<u8>,
    pub enable_mdns: bool,
    pub interface_policy: InterfacePolicy,
    /// Optional explicit local socket addresses to bind (every address must satisfy `interface_policy`).
    pub bind_addrs: Vec<SocketAddr>,
    pub discovery_ttl: Duration,
}

impl Default for LanTransportConfig {
    fn default() -> Self {
        Self {
            alpn: b"/dropsite/1".to_vec(),
            enable_mdns: true,
            interface_policy: InterfacePolicy::LanOnly,
            bind_addrs: Vec::new(),
            discovery_ttl: Duration::from_secs(60),
        }
    }
}
