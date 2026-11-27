use dropsite_identity::DeviceCertificate;
use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    PairingV1,
    StatusPingV1,
    SingleFileTransferV1,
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
