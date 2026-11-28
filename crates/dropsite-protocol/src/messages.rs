use dropsite_identity::DeviceCertificate;
use serde::{Deserialize, Serialize};

use crate::{PROTOCOL_VERSION_V1, PROTOCOL_VERSION_V2, ProtocolError};

/// Bounded v2+ string capability identifier for folder transfers (advertised only via `ExtCapabilitiesV2`).
pub const EXT_CAP_FOLDER_TRANSFER_V1: &str = "dropsite.folder-transfer.v1";
pub const MAX_EXT_CAPABILITIES: usize = 64;
pub const MAX_EXT_CAP_LEN: usize = 64;
pub const MAX_SUPPORTED_VERSIONS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandshakeRole {
    Initiator = 1,
    Responder = 2,
}

impl HandshakeRole {
    pub fn as_byte(self) -> u8 {
        self as u8
    }

    pub fn opposite(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }
}

/// Frozen M1.1/M1.2 `IdentityHello` capability enum.
/// NEVER add new variants here: M1.2 executables reject unknown enum variants during handshake
/// deserialization. Advertise v2+ capabilities exclusively via `ExtCapabilitiesV2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    PairingV1,
    StatusPingV1,
    SingleFileTransferV1,
}

/// Forward-extensible authenticated capability list exchanged post-PoP on `PROTOCOL_VERSION_V2+`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtCapabilitiesV2 {
    pub caps: Vec<String>,
}

impl ExtCapabilitiesV2 {
    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        if self.caps.len() > MAX_EXT_CAPABILITIES {
            return Err(ProtocolError::Violation(format!(
                "ExtCapabilitiesV2 exceeds max entries ({} > {MAX_EXT_CAPABILITIES})",
                self.caps.len()
            )));
        }
        let mut prev: Option<&str> = None;
        for cap in &self.caps {
            if cap.is_empty() || cap.len() > MAX_EXT_CAP_LEN {
                return Err(ProtocolError::Violation(format!(
                    "ExtCapabilitiesV2 entry length out of bounds ({})",
                    cap.len()
                )));
            }
            if !cap.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'.' | b'-' | b'_' | b'/')
            }) {
                return Err(ProtocolError::Violation(
                    "ExtCapabilitiesV2 contains disallowed character".into(),
                ));
            }
            if let Some(p) = prev
                && p >= cap.as_str()
            {
                return Err(ProtocolError::Violation(
                    "ExtCapabilitiesV2 must be strictly sorted and unique".into(),
                ));
            }
            prev = Some(cap.as_str());
        }
        Ok(())
    }

    pub fn contains(&self, cap: &str) -> bool {
        self.caps.iter().any(|c| c == cap)
    }
}

/// Select the highest mutually supported protocol version from `{V1, V2}`.
pub fn negotiate_protocol_version(
    local_supported: &[u16],
    remote_supported: &[u16],
) -> Result<u16, ProtocolError> {
    if remote_supported.is_empty() || remote_supported.len() > MAX_SUPPORTED_VERSIONS {
        return Err(ProtocolError::Violation(
            "remote supported_versions length out of bounds".into(),
        ));
    }
    for v in [PROTOCOL_VERSION_V2, PROTOCOL_VERSION_V1] {
        if local_supported.contains(&v) && remote_supported.contains(&v) {
            return Ok(v);
        }
    }
    Err(ProtocolError::Violation(
        "incompatible protocol version".into(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityHello {
    pub version: u16,
    pub role: HandshakeRole,
    pub supported_versions: Vec<u16>,
    pub supported_caps: Vec<Capability>,
    #[serde(with = "serde_bytes")]
    pub nonce: [u8; 32],
    pub cert: DeviceCertificate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityProof {
    pub role: HandshakeRole,
    #[serde(with = "serde_bytes")]
    pub device_sig: Vec<u8>,
}

/// Step 1 of commit-then-reveal SAS pairing (Initiator -> Responder).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairCommit {
    #[serde(with = "serde_bytes")]
    pub pair_session_id: [u8; 16],
    #[serde(with = "serde_bytes")]
    pub commit_i: [u8; 32],
}

/// Step 2 of commit-then-reveal SAS pairing (Responder -> Initiator).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairChallenge {
    #[serde(with = "serde_bytes")]
    pub pair_session_id: [u8; 16],
    #[serde(with = "serde_bytes")]
    pub r_r: [u8; 32],
}

/// Step 3 of commit-then-reveal SAS pairing (Initiator -> Responder).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairReveal {
    #[serde(with = "serde_bytes")]
    pub pair_session_id: [u8; 16],
    #[serde(with = "serde_bytes")]
    pub r_i: [u8; 32],
}

/// Step 4 explicit user confirmation (exchanged by BOTH peers before granting durable trust).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PairDecision {
    Accept {
        #[serde(with = "serde_bytes")]
        mac: [u8; 32],
    },
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    NotTrusted,
    CommitmentMismatch,
    RateLimited,
    RoleCollision,
    VersionMismatch,
    Rejected,
    ProtocolViolation,
    InvalidTransferOffer,
    TransferBusy,
    InsufficientStorage,
    UnsupportedCapability,
    InvalidStateTransition,
    IntegrityMismatch,
    DuplicateTransferId,
    TrustRevoked,
}

/// Post-handshake control messages gated on device trust (used for M1.1 ping + asymmetric trust detection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMessage {
    Ping { seq: u64 },
    Pong { seq: u64 },
    Error(ErrorCode),
}
