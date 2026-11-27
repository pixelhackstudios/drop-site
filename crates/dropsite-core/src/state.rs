use std::collections::BTreeMap;

use dropsite_identity::{DeviceId, TrustedDeviceRecord, UserId};
use dropsite_transport::{PeerAnnouncement, TransportPrincipal};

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
    PairWithTicket { ticket: String },
    PairWithDiscovered { principal: TransportPrincipal },
    RespondToPairing { session_id_hex: String, accept: bool },
    PingTrustedPeer { ticket: String, seq: u64 },
    RevokeTrust { device_id: DeviceId },
    Shutdown,
}

/// Typed acceptance or rejection returned for every `CoreCommand`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandResult {
    pub command_id: u64,
    pub accepted: bool,
    pub message: String,
}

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
}
