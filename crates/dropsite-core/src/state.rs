use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

use dropsite_identity::{DeviceId, TrustedDeviceRecord, UserId};
use dropsite_transfers::RecoveryOutcome;
use dropsite_transport::{PeerAnnouncement, TransportPrincipal};

use crate::transfer_state::{
    TerminalTransferRecord, TransferDirection, TransferKind, TransferState, TransferView,
};

/// Surfaced startup crash-recovery outcome projected into `CoreSnapshot` (`P1-08`, `P1-16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupRecoveryItem {
    pub staging_key: String,
    pub outcome: RecoveryOutcome,
}

/// A retained file or folder transfer that this device can retry or discard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumableTransferView {
    /// Durable resume identifier, lowercase hexadecimal.
    pub id_hex: String,
    pub kind: TransferKind,
    /// `Outbound` when this device is the original sender.
    pub role: TransferDirection,
    pub peer_device_id: DeviceId,
    pub file_name: String,
    pub total_bytes: u64,
    /// Receiver only: durably checkpointed bytes that will not be resent.
    pub checkpointed_bytes: Option<u64>,
    pub expires_at_unix: u64,
}

/// Pairing session lifecycle state (`PROTOCOL.md` §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingState {
    AwaitingUserConfirm,
    LocalConfirmedAwaitingPeer,
    Paired,
    Rejected,
    CommitUncertain,
    TimedOut,
}

/// Active pairing prompt projected into `CoreSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPairingView {
    pub session_id_hex: String,
    pub peer_device_id: DeviceId,
    pub peer_label: String,
    /// User-facing 6-digit SAS (display only; never emit in structured `tracing` logs).
    pub sas_display: String,
    pub state: PairingState,
}

/// Expresses user or CLI intent to `dropsite-core`.
#[derive(Debug, Clone)]
pub enum CoreCommand {
    PairWithTicket {
        ticket: String,
    },
    PairWithDiscovered {
        principal: TransportPrincipal,
    },
    RespondToPairing {
        session_id_hex: String,
        accept: bool,
    },
    PingTrustedPeer {
        ticket: String,
        seq: u64,
    },
    RevokeTrust {
        device_id: DeviceId,
    },
    SendFile {
        ticket: String,
        source_path: PathBuf,
    },
    SendFolder {
        ticket: String,
        source_path: PathBuf,
    },
    RespondToTransferOffer {
        local_id: u64,
        accept: bool,
    },
    CancelTransfer {
        local_id: u64,
    },
    /// Retry a retained file or folder transfer. The original sender starts the
    /// attempt itself; a receiver asks the sender at `ticket` to start it.
    RetryTransfer {
        id_hex: String,
        ticket: String,
    },
    /// Durably end local eligibility of a retained transfer and release it.
    DiscardResumable {
        id_hex: String,
    },
    Shutdown,
}

/// Typed acceptance or rejection returned for every `CoreCommand`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandResult {
    pub command_id: u64,
    pub accepted: bool,
    pub message: String,
}

/// Maximum retained runtime staging cleanup errors in `CoreSnapshot` (`INV-PERF-03`, `P1-17`).
pub const MAX_RETAINED_STAGING_CLEANUP_ERRORS: usize = 64;

/// Authoritative application state projection (single source of truth, `INV-STATE-01`).
#[derive(Debug, Clone)]
pub struct CoreSnapshot {
    pub seq: u64,
    pub user_id: UserId,
    pub device_id: DeviceId,
    pub device_label: String,
    pub connection_ticket: String,
    pub discovered_peers: BTreeMap<TransportPrincipal, PeerAnnouncement>,
    pub trusted_devices: Vec<TrustedDeviceRecord>,
    pub pending_pairings: BTreeMap<String, PendingPairingView>,
    pub pending_transfer_offers: BTreeMap<u64, TransferView>,
    pub active_transfers: BTreeMap<u64, TransferView>,
    pub terminal_transfers: VecDeque<TerminalTransferRecord>,
    pub latest_terminal_seq: u64,
    pub oldest_retained_terminal_seq: Option<u64>,
    pub evicted_terminal_count: u64,
    /// Surfaced startup crash-recovery outcomes, including `RecoveredIdentityUncertain` (`P1-08`, `P1-16`).
    pub startup_recovery_outcomes: Vec<StartupRecoveryItem>,
    /// Surfaced startup crash-recovery errors (`P1-11`; never silently swallowed).
    pub startup_recovery_errors: Vec<String>,
    /// Bounded runtime staging cleanup errors (`P1-17`; never silently discarded).
    pub staging_cleanup_errors: VecDeque<String>,
    /// Retained single-file transfers keyed by durable resume ID (M1.4).
    pub resumable_transfers: BTreeMap<String, ResumableTransferView>,
}

impl CoreSnapshot {
    /// Returns the exact number of evicted terminal transfer records missed by a subscriber
    /// whose last observed terminal sequence was `last_seen_terminal_seq` (0 = no history gap).
    pub fn terminal_gap_since(&self, last_seen_terminal_seq: u64) -> u64 {
        let Some(oldest) = self.oldest_retained_terminal_seq else {
            return 0;
        };
        let next_expected = last_seen_terminal_seq.saturating_add(1);
        oldest.saturating_sub(next_expected)
    }
}

/// Bounded transition stream; lagged subscribers must resync from `CoreHandle::snapshot()`.
#[derive(Debug, Clone)]
pub enum CoreEvent {
    SnapshotUpdated {
        seq: u64,
    },
    PeerDiscovered {
        seq: u64,
        principal: TransportPrincipal,
    },
    PeerExpired {
        seq: u64,
        principal: TransportPrincipal,
    },
    PairingPrompt {
        seq: u64,
        session_id_hex: String,
        peer_device_id: DeviceId,
        peer_label: String,
        sas_display: String,
    },
    PairingCompleted {
        seq: u64,
        session_id_hex: String,
        peer_device_id: DeviceId,
    },
    PairingFailed {
        seq: u64,
        session_id_hex: String,
        reason: String,
    },
    PeerNotTrusted {
        seq: u64,
        peer_device_id: DeviceId,
    },
    PingSucceeded {
        seq: u64,
        peer_device_id: DeviceId,
        ping_seq: u64,
    },
    TrustChanged {
        seq: u64,
    },
    TransferOfferReceived {
        seq: u64,
        local_id: u64,
        transfer_id_hex: String,
        kind: TransferKind,
        peer_device_id: DeviceId,
        peer_label: String,
        file_name: String,
        total_bytes: u64,
        file_count: Option<u64>,
        dir_count: Option<u64>,
        manifest_bytes: Option<u64>,
    },
    TransferStateChanged {
        seq: u64,
        local_id: u64,
        transfer_id_hex: String,
        state: TransferState,
    },
    TransferProgress {
        seq: u64,
        local_id: u64,
        transfer_id_hex: String,
        bytes_transferred: u64,
        total_bytes: u64,
    },
    TransferTerminal {
        seq: u64,
        terminal_seq: u64,
        local_id: u64,
        transfer_id_hex: String,
        kind: TransferKind,
        state: TransferState,
    },
}
