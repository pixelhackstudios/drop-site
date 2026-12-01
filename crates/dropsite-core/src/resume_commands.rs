//! Retained single-file transfer discovery, retry, and discard (M1.4).
//!
//! `CoreSnapshot::resumable_transfers` projects both roles. The original
//! sender is the only retry initiator; a receiver's request is delivered to it
//! as an authenticated intent (`PROTOCOL.md` §7).

use std::sync::Arc;

use dropsite_protocol::file_resume::FileResumeId;
use dropsite_protocol::folder_resume::FolderResumeId;
use dropsite_transfers::{SenderResumeStore, TransferError};
use dropsite_transport::ConnectionTicket;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::resume_lifecycle::DiscardOutcome;
use crate::resume_recovery::expires_at;
use crate::state::{CommandResult, ResumableTransferView};
use crate::transfer_state::{TransferDirection, TransferKind, TransferState};
use crate::{CoreError, CoreEvent};

pub(crate) fn id_hex(id: FileResumeId) -> String {
    hex::encode(id.0)
}

fn parse_id(id_hex: &str) -> Option<FileResumeId> {
    let bytes = hex::decode(id_hex).ok()?;
    Some(FileResumeId(bytes.try_into().ok()?))
}

/// Refresh the resumable-transfer projection from Core-owned state.
pub(crate) async fn publish_resumable(shared: &Arc<RuntimeShared>) {
    let mut views = shared
        .retained_resumes
        .lock()
        .await
        .values()
        .map(|claim| {
            let record = &claim.record;
            ResumableTransferView {
                id_hex: id_hex(record.commitment.id),
                kind: TransferKind::SingleFile,
                role: TransferDirection::Inbound,
                peer_device_id: record.commitment.sender,
                file_name: record.commitment.file_name.clone(),
                total_bytes: record.commitment.total_bytes,
                checkpointed_bytes: Some(record.checkpointed_prefix),
                expires_at_unix: expires_at(record.accepted_at_unix),
            }
        })
        .collect::<Vec<_>>();
    if let Some(profile) = shared.config.resume_state_dir.clone()
        && shared.config.handshake_policy().advertise_file_resume
    {
        let local = shared.identity.device_id();
        let listed = tokio::task::spawn_blocking(move || {
            SenderResumeStore::open(&profile)?.retain(|_| true)
        })
        .await;
        if let Ok(Ok(records)) = listed {
            views.extend(
                records
                    .into_iter()
                    .filter(|record| record.commitment.sender == local)
                    .map(|record| ResumableTransferView {
                        id_hex: id_hex(record.commitment.id),
                        kind: TransferKind::SingleFile,
                        role: TransferDirection::Outbound,
                        peer_device_id: record.commitment.receiver,
                        file_name: record.commitment.file_name,
                        total_bytes: record.commitment.total_bytes,
                        checkpointed_bytes: None,
                        expires_at_unix: expires_at(record.accepted_at_unix),
                    }),
            );
        }
    }
    if shared.config.handshake_policy().advertise_folder_resume {
        views.extend(crate::folder_resume_commands::views(shared).await);
    }
    let views: std::collections::BTreeMap<_, _> = views
        .into_iter()
        .map(|view| (view.id_hex.clone(), view))
        .collect();
    if shared.snapshot_tx.borrow().resumable_transfers == views {
        return;
    }
    let seq = mutate_snapshot(shared, |state| state.resumable_transfers = views).await;
    let _ = shared.event_tx.send(CoreEvent::SnapshotUpdated { seq });
}

/// One in-flight sender attempt per durable ID. Later requests coalesce.
pub(crate) struct SenderRetryGuard {
    shared: Arc<RuntimeShared>,
    id: [u8; 16],
}

impl SenderRetryGuard {
    pub(crate) fn claim(shared: &Arc<RuntimeShared>, id: FileResumeId) -> Option<Self> {
        Self::claim_raw(shared, id.0)
    }

    pub(crate) fn claim_folder(
        shared: &Arc<RuntimeShared>,
        id: dropsite_protocol::folder_resume::FolderResumeId,
    ) -> Option<Self> {
        Self::claim_raw(shared, id.0)
    }

    fn claim_raw(shared: &Arc<RuntimeShared>, id: [u8; 16]) -> Option<Self> {
        let mut active = shared.sender_retries.lock().ok()?;
        active.insert(id).then(|| Self {
            shared: shared.clone(),
            id,
        })
    }
}

impl Drop for SenderRetryGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = self.shared.sender_retries.lock() {
            active.remove(&self.id);
        }
    }
}

fn result(command_id: u64, accepted: bool, message: impl Into<String>) -> CommandResult {
    CommandResult {
        command_id,
        accepted,
        message: message.into(),
    }
}

fn local_role(shared: &RuntimeShared, id_hex: &str) -> Option<(TransferKind, TransferDirection)> {
    shared
        .snapshot_tx
        .borrow()
        .resumable_transfers
        .get(id_hex)
        .map(|view| (view.kind, view.role))
}

pub(crate) async fn handle_retry(
    shared: Arc<RuntimeShared>,
    command_id: u64,
    id_hex: String,
    ticket: String,
) -> CommandResult {
    let Some(id) = parse_id(&id_hex) else {
        return result(command_id, false, "invalid resume ID");
    };
    let ticket = match ConnectionTicket::decode_string(&ticket) {
        Ok(ticket) => ticket,
        Err(error) => return result(command_id, false, error.to_string()),
    };
    publish_resumable(&shared).await;
    match local_role(&shared, &id_hex) {
        Some((TransferKind::SingleFile, TransferDirection::Outbound)) => {
            tokio::spawn(async move {
                if let Err(error) = crate::resume_retry_send::send_retry(shared, ticket, id).await {
                    tracing::debug!(error = %error, "sender retry ended before an attempt");
                }
            });
            result(command_id, true, "retry started")
        }
        Some((TransferKind::SingleFile, TransferDirection::Inbound)) => {
            match crate::resume_intent::request_retry(&shared, ticket, id).await {
                Ok(()) => result(command_id, true, "retry requested from the original sender"),
                Err(error) => result(command_id, false, error.to_string()),
            }
        }
        Some((TransferKind::Folder, TransferDirection::Outbound)) => {
            crate::folder_resume_commands::spawn_retry(shared, ticket, FolderResumeId(id.0));
            result(command_id, true, "retry started")
        }
        Some((TransferKind::Folder, TransferDirection::Inbound)) => {
            match crate::folder_resume_intent::request(&shared, ticket, FolderResumeId(id.0)).await
            {
                Ok(()) => result(command_id, true, "retry requested from the original sender"),
                Err(error) => result(command_id, false, error.to_string()),
            }
        }
        None => result(command_id, false, "no retained transfer with that ID"),
    }
}

pub(crate) async fn handle_discard(
    shared: Arc<RuntimeShared>,
    command_id: u64,
    id_hex: String,
) -> CommandResult {
    let Some(id) = parse_id(&id_hex) else {
        return result(command_id, false, "invalid resume ID");
    };
    publish_resumable(&shared).await;
    let outcome = match local_role(&shared, &id_hex) {
        Some((TransferKind::Folder, role)) => {
            crate::folder_resume_commands::discard(&shared, FolderResumeId(id.0), role).await
        }
        _ => discard(&shared, id).await,
    };
    publish_resumable(&shared).await;
    match outcome {
        Ok(DiscardOutcome::Completed) => result(command_id, true, "discarded"),
        Ok(DiscardOutcome::CleanupPending(error)) => result(
            command_id,
            true,
            format!("{DISCARD_CLEANUP_PENDING}: {error}"),
        ),
        Ok(DiscardOutcome::InvalidationFailed(error)) => result(
            command_id,
            false,
            format!("discard failed: eligibility record not invalidated; Core will retry: {error}"),
        ),
        Ok(DiscardOutcome::Uncertain(error)) => result(
            command_id,
            false,
            format!("discard outcome uncertain: {error}"),
        ),
        Err(error) => result(command_id, false, error.to_string()),
    }
}

/// Prefix of an accepted discard whose eligibility is durably invalidated
/// but whose remaining bytes are still being removed.
pub const DISCARD_CLEANUP_PENDING: &str = "discarded; cleanup pending";

async fn discard(
    shared: &Arc<RuntimeShared>,
    id: FileResumeId,
) -> Result<DiscardOutcome, CoreError> {
    let claim = {
        let mut owned = shared.retained_resumes.lock().await;
        let key = owned
            .iter()
            .find(|(_, claim)| claim.record.commitment.id == id)
            .map(|(key, _)| key.clone());
        key.and_then(|key| owned.remove(&key))
    };
    if let Some(claim) = claim {
        let root = shared
            .get_or_open_receive_root()
            .await?
            .ok_or_else(|| TransferError::Io("receive root unavailable".into()))?;
        return Ok(crate::resume_lifecycle::discard_claim(shared, root, claim).await);
    }
    let Some(profile) = shared.config.resume_state_dir.clone() else {
        return Err(TransferError::Io("no retained transfer with that ID".into()).into());
    };
    let Some(_guard) = SenderRetryGuard::claim(shared, id) else {
        return Err(TransferError::Io("a retry is in progress; cancel it first".into()).into());
    };
    let local = shared.identity.device_id();
    tokio::task::spawn_blocking(move || {
        let store = SenderResumeStore::open(&profile)?;
        match store.read(id)? {
            Some(record) if record.commitment.sender == local => store.remove(id),
            _ => Err(TransferError::Io(
                "no retained transfer with that ID".into(),
            )),
        }
    })
    .await
    .map_err(|error| {
        TransferError::Io(format!("discard outcome uncertain: worker failed: {error}"))
    })??;
    Ok(DiscardOutcome::Completed)
}

/// Whether a terminal sender state ends eligibility of its durable record.
pub(crate) fn ends_sender_eligibility(state: &TransferState) -> bool {
    matches!(
        state,
        TransferState::Completed { .. } | TransferState::Cancelled { .. }
    )
}
