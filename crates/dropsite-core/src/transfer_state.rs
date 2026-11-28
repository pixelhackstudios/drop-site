use dropsite_identity::DeviceId;
use dropsite_protocol::TransferId;
use dropsite_transfers::DurabilityLevel;

use crate::state::CoreSnapshot;

/// Maximum retained historical terminal transfer records in `CoreSnapshot`.
/// Older entries are evicted with explicit `oldest_retained_terminal_seq` / `evicted_terminal_count`
/// tracking so lagged subscribers always detect any history gap rather than suffering silent loss.
pub const MAX_RETAINED_TERMINAL_TRANSFERS: usize = 64;

/// Authenticated wire-session transfer binding (`PROTOCOL.md` §5.1).
/// Distinct authenticated connections (`session_h_id`) from the same trusted `DeviceId` are
/// strictly isolated even if they carry identical `TransferId`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WireTransferKey {
    pub peer_device_id: DeviceId,
    pub session_h_id: [u8; 32],
    pub transfer_id: TransferId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransferKind {
    SingleFile,
    Folder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Inbound,
    Outbound,
}

/// Authoritative transfer lifecycle state projected into `CoreSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferState {
    Offered,
    PendingConsent,
    Preparing,
    Streaming,
    Finalizing,
    Completed {
        final_name: String,
        durability: DurabilityLevel,
    },
    /// Sender sent payload FIN, but link dropped or timed out before verified `TransferComplete`.
    CompletionUncertain {
        reason: String,
    },
    /// Receiver atomic rename succeeded, but post-rename directory sync or record persistence failed.
    FinalizedDurabilityUncertain {
        final_name: String,
        reason: String,
    },
    Rejected {
        reason: String,
    },
    Cancelled {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

impl TransferState {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed { .. }
                | Self::CompletionUncertain { .. }
                | Self::FinalizedDurabilityUncertain { .. }
                | Self::Rejected { .. }
                | Self::Cancelled { .. }
                | Self::Failed { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferView {
    /// Core-assigned monotonic local identifier (globally unique across peers and sessions).
    pub local_id: u64,
    pub transfer_id_hex: String,
    pub kind: TransferKind,
    pub direction: TransferDirection,
    pub peer_device_id: DeviceId,
    pub peer_label: String,
    /// File name (for SingleFile) or root folder name (for Folder).
    pub file_name: String,
    pub total_bytes: u64,
    /// Total file count for Folder transfers (`None` for SingleFile).
    pub file_count: Option<u64>,
    /// Total directory count for Folder transfers (`None` for SingleFile).
    pub dir_count: Option<u64>,
    /// Declared canonical manifest byte length for Folder transfers (`None` for SingleFile).
    pub manifest_bytes: Option<u64>,
    /// Canonical manifest bytes sent or received so far (`Folder` manifest phase, `P2-4`).
    pub manifest_bytes_transferred: u64,
    /// Staged subdirectories created so far (`Folder` `StagingDirs` phase, `P2-4`).
    pub dirs_staged: u64,
    /// Source file index currently being hashed during lazy `Folder` Bao prep (`P2-4`).
    pub prep_entry_index: Option<u64>,
    /// Bao preparation bytes hashed for the current file (`SingleFile` or `prep_entry_index`).
    pub bytes_prepared: u64,
    /// Payload bytes transferred across verified Bao streams.
    pub bytes_transferred: u64,
    /// Authenticated payload bytes received on this retry, excluding retained bytes.
    pub resume_payload_bytes: Option<u64>,
    /// Sender retry only: encoded Bao bytes (payload and proofs) written to the
    /// data stream. Excludes QUIC and TLS framing.
    pub resume_stream_bytes: Option<u64>,
    /// Durable resume ID (hex) when this transfer is a retry attempt of a
    /// retained single-file transfer. Correlates the attempt with
    /// `CoreSnapshot::resumable_transfers` and `CoreCommand::RetryTransfer`.
    pub resume_id_hex: Option<String>,
    /// Why a transfer between resume-capable peers proceeds without resume:
    /// a peer's retention limit was reached before any commitment (D4).
    pub resume_fallback: Option<String>,
    /// Source entries audited during post-stream `Folder` tree audit (`P2-4`).
    pub entries_audited: u64,
    /// Directories synced during pre-rename bottom-up `Folder` finalization (`P2-4`).
    pub dirs_synced: u64,
    pub state: TransferState,
    /// Bao root hex (SingleFile) or folder tree_root hex (Folder) once committed.
    pub bao_root_hex: Option<String>,
    /// Honest platform durability guarantee achieved on receiver finalization (`INV-FS-03`, `P1-10`).
    pub durability: Option<DurabilityLevel>,
}

/// Sequence-numbered terminal transfer outcome retained in `CoreSnapshot::terminal_transfers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalTransferRecord {
    pub terminal_seq: u64,
    pub view: TransferView,
}

/// Record a terminal transfer outcome into `CoreSnapshot`, enforcing bounded retention while
/// updating `latest_terminal_seq`, `oldest_retained_terminal_seq`, and `evicted_terminal_count`.
pub fn record_terminal_transfer(st: &mut CoreSnapshot, view: TransferView) -> u64 {
    st.pending_transfer_offers.remove(&view.local_id);
    st.active_transfers.remove(&view.local_id);
    st.latest_terminal_seq += 1;
    let terminal_seq = st.latest_terminal_seq;
    st.terminal_transfers
        .push_back(TerminalTransferRecord { terminal_seq, view });
    while st.terminal_transfers.len() > MAX_RETAINED_TERMINAL_TRANSFERS {
        st.terminal_transfers.pop_front();
        st.evicted_terminal_count += 1;
    }
    st.oldest_retained_terminal_seq = st.terminal_transfers.front().map(|r| r.terminal_seq);
    terminal_seq
}
