use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use dropsite_transfers::{
    FinalizeFaultHooks, FreeSpaceProvider, StreamIoFaultHooks, TransferBudgetConfig,
};
use dropsite_transport::LanTransportConfig;

use crate::pairing::PAIRING_TIMEOUT;
use crate::wire::HandshakePolicy;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_STREAM_SETUP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_TRANSFER_OFFER_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_TRANSFER_CONSENT_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_FINALIZE_ACK_TIMEOUT: Duration = Duration::from_secs(60);

/// Compile-time capability gate (`P1-06`, `PROTOCOL.md` §6.1): enabled in Slice 3 now that
/// end-to-end M1.3 folder transfer runtime is complete.
pub const FOLDER_TRANSFER_SUPPORTED: bool = true;
/// Compile-time capability gate for single-file resume (`PROTOCOL.md` §7),
/// enabled at M1.4 Slice 1 release activation. Advertisement still requires a
/// persistent profile (`CoreConfig::resume_state_dir`) and bilateral support.
/// The fault hooks remain behind the test-only `resume-test-hooks` feature.
pub const FILE_RESUME_SUPPORTED: bool = true;
/// Folder resume requires a persistent profile and bilateral folder support.
pub const FOLDER_RESUME_SUPPORTED: bool = true;

#[derive(Clone)]
pub struct CoreConfig {
    pub transport: LanTransportConfig,
    pub pairing_timeout: Duration,
    pub connect_timeout: Duration,
    pub handshake_timeout: Duration,
    pub stream_setup_timeout: Duration,
    pub transfer_offer_timeout: Duration,
    pub transfer_consent_timeout: Duration,
    pub transfer_idle_timeout: Duration,
    pub finalize_ack_timeout: Duration,
    pub receive_dir: Option<PathBuf>,
    pub resume_state_dir: Option<PathBuf>,
    pub transfer_budgets: TransferBudgetConfig,
    pub free_space: Option<Arc<dyn FreeSpaceProvider>>,
    pub advertise_single_file_transfer: bool,
    pub advertise_folder_transfer: bool,
    pub advertise_folder_resume: bool,
    #[cfg(test)]
    pub(crate) after_folder_retry_sender_admission: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(crate) during_folder_retry_send: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(crate) before_folder_retry_receiver_decision: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(crate) before_folder_retry_receiver_registration: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(crate) before_folder_resume_ack: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    #[cfg(test)]
    pub(crate) after_first_folder_catalog_chunk: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(crate) interrupt_folder_payload_at: Option<u64>,
    #[cfg(test)]
    pub(crate) folder_payload_interrupt_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    pub advertise_file_resume: bool,
    pub enable_protocol_v2: bool,
    #[doc(hidden)]
    pub finalize_fault_hooks: FinalizeFaultHooks,
    #[doc(hidden)]
    pub stream_io_fault_hooks: StreamIoFaultHooks,
    #[cfg(test)]
    pub(crate) reset_before_resume_ack: bool,
    #[cfg(test)]
    pub(crate) trust_observation_interval: Duration,
    #[cfg(test)]
    pub(crate) resume_sweep_interval: Duration,
    /// Seconds added to the wall clock for resume eligibility checks.
    #[cfg(test)]
    pub(crate) resume_clock_offset_secs: Arc<std::sync::atomic::AtomicU64>,
    /// Runs at the publication boundary, after every earlier authorization
    /// and cancellation check and immediately before the locked trust check.
    #[cfg(test)]
    pub(crate) before_publication: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Make the receiver's resume retention limit appear reached.
    #[cfg(test)]
    pub(crate) receiver_resume_capacity_exhausted: bool,
    /// Delay retry activation after the attempt is registered.
    #[cfg(test)]
    pub(crate) retry_activation_delay: Duration,
    /// Reset the control stream after the sender record is persisted and
    /// before `Commit` is written.
    #[cfg(test)]
    pub(crate) reset_before_resume_commit: bool,
}

impl CoreConfig {
    pub fn handshake_policy(&self) -> HandshakePolicy {
        HandshakePolicy {
            advertise_single_file_transfer: self.advertise_single_file_transfer,
            advertise_folder_transfer: self.advertise_folder_transfer && FOLDER_TRANSFER_SUPPORTED,
            advertise_folder_resume: self.advertise_folder_resume
                && self.advertise_folder_transfer
                && FOLDER_TRANSFER_SUPPORTED
                && FOLDER_RESUME_SUPPORTED
                && self.resume_state_dir.is_some(),
            advertise_file_resume: self.advertise_file_resume
                && FILE_RESUME_SUPPORTED
                && self.resume_state_dir.is_some(),
            enable_protocol_v2: self.enable_protocol_v2,
        }
    }
}

impl std::fmt::Debug for CoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreConfig")
            .field("transport", &self.transport)
            .field("pairing_timeout", &self.pairing_timeout)
            .field("receive_dir_configured", &self.receive_dir.is_some())
            .field(
                "resume_state_dir_configured",
                &self.resume_state_dir.is_some(),
            )
            .field("transfer_budgets", &self.transfer_budgets)
            .field(
                "advertise_single_file_transfer",
                &self.advertise_single_file_transfer,
            )
            .field("advertise_folder_transfer", &self.advertise_folder_transfer)
            .field("advertise_folder_resume", &self.advertise_folder_resume)
            .field("advertise_file_resume", &self.advertise_file_resume)
            .field("folder_transfer_supported", &FOLDER_TRANSFER_SUPPORTED)
            .field("enable_protocol_v2", &self.enable_protocol_v2)
            .finish()
    }
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            transport: LanTransportConfig::default(),
            pairing_timeout: PAIRING_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            stream_setup_timeout: DEFAULT_STREAM_SETUP_TIMEOUT,
            transfer_offer_timeout: DEFAULT_TRANSFER_OFFER_TIMEOUT,
            transfer_consent_timeout: DEFAULT_TRANSFER_CONSENT_TIMEOUT,
            transfer_idle_timeout: DEFAULT_TRANSFER_IDLE_TIMEOUT,
            finalize_ack_timeout: DEFAULT_FINALIZE_ACK_TIMEOUT,
            receive_dir: None,
            resume_state_dir: None,
            transfer_budgets: TransferBudgetConfig::default(),
            free_space: None,
            advertise_single_file_transfer: true,
            advertise_folder_transfer: FOLDER_TRANSFER_SUPPORTED,
            advertise_folder_resume: false,
            #[cfg(test)]
            after_folder_retry_sender_admission: None,
            #[cfg(test)]
            during_folder_retry_send: None,
            #[cfg(test)]
            before_folder_retry_receiver_decision: None,
            #[cfg(test)]
            before_folder_retry_receiver_registration: None,
            #[cfg(test)]
            before_folder_resume_ack: None,
            #[cfg(test)]
            after_first_folder_catalog_chunk: None,
            #[cfg(test)]
            interrupt_folder_payload_at: None,
            #[cfg(test)]
            folder_payload_interrupt_hook: None,
            advertise_file_resume: false,
            enable_protocol_v2: true,
            finalize_fault_hooks: FinalizeFaultHooks::default(),
            stream_io_fault_hooks: StreamIoFaultHooks::default(),
            #[cfg(test)]
            reset_before_resume_ack: false,
            #[cfg(test)]
            trust_observation_interval: crate::transfer_trust::TRUST_OBSERVATION_INTERVAL,
            #[cfg(test)]
            resume_sweep_interval: crate::resume_lifecycle::RESUME_SWEEP_INTERVAL,
            #[cfg(test)]
            resume_clock_offset_secs: Arc::default(),
            #[cfg(test)]
            before_publication: None,
            #[cfg(test)]
            receiver_resume_capacity_exhausted: false,
            #[cfg(test)]
            retry_activation_delay: Duration::ZERO,
            #[cfg(test)]
            reset_before_resume_commit: false,
        }
    }
}

#[cfg(test)]
mod capability_tests {
    use super::CoreConfig;

    #[test]
    fn folder_resume_requires_opt_in_persistent_state_and_folder_transfer() {
        let mut config = CoreConfig::default();
        assert!(!config.handshake_policy().advertise_folder_resume);
        config.advertise_folder_resume = true;
        assert!(!config.handshake_policy().advertise_folder_resume);
        config.resume_state_dir = Some("profile".into());
        assert!(config.handshake_policy().advertise_folder_resume);
        config.advertise_folder_transfer = false;
        assert!(!config.handshake_policy().advertise_folder_resume);
    }
}
