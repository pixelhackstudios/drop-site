#![forbid(unsafe_code)]

//! DropSite authoritative application core (`INV-STATE-01`).
//!
//! Zero GUI dependencies. Consumed identically by `apps/cli` and future `apps/desktop`.

mod commands;
mod config;
mod control;
pub mod engine;
mod folder_inbound;
mod folder_inbound_active;
mod folder_inbound_stage;
mod folder_io;
mod folder_outbound;
mod folder_outbound_active;
mod folder_outbound_cmd;
mod folder_outbound_manifest;
mod folder_resume_commands;
mod folder_resume_initial;
mod folder_resume_initial_receive;
mod folder_resume_intent;
mod folder_resume_repair;
mod folder_resume_retained;
mod folder_resume_retry;
mod folder_resume_retry_send;
mod folder_stream_recv;
mod folder_stream_recv_fin;
mod folder_stream_send;
pub mod folder_wire;
pub mod pairing;
mod pairing_session;
mod publication_guard;
mod rate_limit;
mod resume_attempt;
mod resume_capacity;
mod resume_commands;
mod resume_initial_receive;
mod resume_initial_send;
mod resume_intent;
mod resume_lifecycle;
mod resume_recovery;
mod resume_retry_receive;
mod resume_retry_send;
mod session;
pub mod state;
mod transfer_inbound;
mod transfer_inbound_active;
mod transfer_io;
mod transfer_outbound;
mod transfer_outbound_active;
mod transfer_registry;
pub mod transfer_state;
mod transfer_stream_recv;
mod transfer_stream_recv_fin;
mod transfer_stream_send;
mod transfer_trust;
mod trust_gate;
pub mod wire;
mod wire_io;

use thiserror::Error;

pub use config::FOLDER_TRANSFER_SUPPORTED;
pub use dropsite_identity::{
    DeviceId, EncryptedFileSecretStore, FileTrustStore, LocalIdentity, SecretBytes, SecretStore,
    TrustStore, TrustedDeviceRecord, UserId,
};
pub use dropsite_protocol::CompletionDurability;
pub use dropsite_transfers::{
    BudgetSnapshot, DurabilityLevel, FinalizeFaultHooks, FreeSpaceProvider, MockFreeSpaceProvider,
    OsFreeSpaceProvider, RecoveryOutcome, RecoveryReport, StreamIoFaultHooks, TransferBudgetConfig,
    TransferError,
};
pub use dropsite_transport::{InterfacePolicy, LanTransportConfig};
pub use engine::{CoreConfig, CoreHandle, start_core, start_core_with_config};
pub use pairing::{
    InboundSlotAction, PAIRING_TIMEOUT, PairingOutcome, PairingRateLimiter, PairingSlotKind,
    should_yield_simultaneous_pairing,
};
pub use resume_commands::DISCARD_CLEANUP_PENDING;
pub use state::{
    CommandResult, CoreCommand, CoreEvent, CoreSnapshot, PairingState, PendingPairingView,
    ResumableTransferView, StartupRecoveryItem,
};
pub use transfer_state::{
    MAX_RETAINED_TERMINAL_TRANSFERS, TerminalTransferRecord, TransferDirection, TransferKind,
    TransferState, TransferView, WireTransferKey,
};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("identity error: {0}")]
    Identity(#[from] dropsite_identity::IdentityError),
    #[error("protocol error: {0}")]
    Protocol(#[from] dropsite_protocol::ProtocolError),
    #[error("transport error: {0}")]
    Transport(#[from] dropsite_transport::TransportError),
    #[error("transfer error: {0}")]
    Transfer(#[from] dropsite_transfers::TransferError),
    #[error("pairing rate-limited: {0}")]
    RateLimited(String),
    #[error("operation timed out: {0}")]
    TimedOut(String),
    #[error("remote peer {0} is not locally trusted (pair before sending trusted commands)")]
    LocalNotTrusted(DeviceId),
    #[error("remote peer {0} does not trust this device (re-pair required)")]
    NotTrusted(DeviceId),
}

#[cfg(test)]
mod folder_publication_test;
#[cfg(test)]
mod folder_resume_concurrent_test;
#[cfg(test)]
mod folder_resume_initial_cases_test;
#[cfg(test)]
mod folder_resume_initial_test;
#[cfg(all(test, target_os = "linux"))]
mod folder_resume_measure_test;
#[cfg(all(test, target_os = "linux"))]
mod folder_resume_process_test;
#[cfg(test)]
mod folder_resume_review_test;
#[cfg(test)]
mod resume_capacity_test;
#[cfg(test)]
mod resume_checkpoint_policy_test;
#[cfg(test)]
mod resume_discard_test;
#[cfg(test)]
mod resume_fallback_test;
#[cfg(test)]
mod resume_integration_test;
#[cfg(test)]
mod resume_lifecycle_test;
#[cfg(all(test, target_os = "linux"))]
mod resume_measure_checkpoint_test;
#[cfg(all(test, target_os = "linux"))]
mod resume_measure_test;
#[cfg(all(test, target_os = "linux"))]
mod resume_offline_lan_test;
#[cfg(test)]
mod resume_ownership_test;
#[cfg(test)]
mod resume_publication_test;
#[cfg(test)]
mod resume_trust_test;
