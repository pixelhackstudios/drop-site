#![forbid(unsafe_code)]

//! DropSite authoritative application core (`INV-STATE-01`).
//!
//! Zero GUI dependencies. Consumed identically by `apps/cli` and future `apps/desktop`.

pub mod engine;
pub mod pairing;
mod session;
pub mod state;
pub mod wire;

use thiserror::Error;

pub use dropsite_identity::{
    DeviceId, EncryptedFileSecretStore, FileTrustStore, LocalIdentity, SecretBytes, SecretStore,
    TrustStore, TrustedDeviceRecord, UserId,
};
pub use dropsite_transport::{InterfacePolicy, LanTransportConfig};
pub use engine::{CoreHandle, start_core};
pub use pairing::{PairingOutcome, PairingRateLimiter, should_yield_simultaneous_pairing};
pub use state::{
    CommandResult, CoreCommand, CoreEvent, CoreSnapshot, PairingState, PendingPairingView,
};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("identity error: {0}")]
    Identity(#[from] dropsite_identity::IdentityError),
    #[error("protocol error: {0}")]
    Protocol(#[from] dropsite_protocol::ProtocolError),
    #[error("transport error: {0}")]
    Transport(#[from] dropsite_transport::TransportError),
    #[error("pairing rate-limited: {0}")]
    RateLimited(String),
    #[error("remote peer {0} does not trust this device (re-pair required)")]
    NotTrusted(DeviceId),
}
