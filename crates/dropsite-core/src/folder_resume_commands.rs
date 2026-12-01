use std::sync::Arc;

use dropsite_protocol::folder_resume::FolderResumeId;
use dropsite_transfers::{SenderResumeStore, TransferError};
use dropsite_transport::ConnectionTicket;

use crate::CoreError;
use crate::engine::RuntimeShared;
use crate::resume_commands::SenderRetryGuard;
use crate::resume_lifecycle::DiscardOutcome;
use crate::resume_recovery::{expires_at, within_expiry};
use crate::state::ResumableTransferView;
use crate::transfer_state::{TransferDirection, TransferKind};

pub(crate) async fn views(shared: &Arc<RuntimeShared>) -> Vec<ResumableTransferView> {
    let mut views = shared
        .retained_folder_resumes
        .lock()
        .await
        .values()
        .filter(|claim| within_expiry(&shared.config, claim.record.accepted_at_unix))
        .map(|claim| {
            let record = &claim.record;
            ResumableTransferView {
                id_hex: hex::encode(record.commitment.id.0),
                kind: TransferKind::Folder,
                role: TransferDirection::Inbound,
                peer_device_id: record.commitment.sender,
                file_name: record.commitment.offer.root_name.clone(),
                total_bytes: record.commitment.offer.total_bytes,
                checkpointed_bytes: None,
                expires_at_unix: expires_at(record.accepted_at_unix),
            }
        })
        .collect::<Vec<_>>();
    if let Some(profile) = shared.config.resume_state_dir.clone() {
        let local = shared.identity.device_id();
        let records = tokio::task::spawn_blocking(move || {
            SenderResumeStore::open(&profile)?.retain_folders(|_| true)
        })
        .await;
        if let Ok(Ok(records)) = records {
            views.extend(
                records
                    .into_iter()
                    .filter(|record| {
                        record.commitment.sender == local
                            && within_expiry(&shared.config, record.accepted_at_unix)
                    })
                    .map(|record| ResumableTransferView {
                        id_hex: hex::encode(record.commitment.id.0),
                        kind: TransferKind::Folder,
                        role: TransferDirection::Outbound,
                        peer_device_id: record.commitment.receiver,
                        file_name: record.commitment.offer.root_name,
                        total_bytes: record.commitment.offer.total_bytes,
                        checkpointed_bytes: None,
                        expires_at_unix: expires_at(record.accepted_at_unix),
                    }),
            );
        }
    }
    views
}

pub(crate) fn spawn_retry(
    shared: Arc<RuntimeShared>,
    ticket: ConnectionTicket,
    id: FolderResumeId,
) {
    tokio::spawn(async move {
        if let Err(error) = crate::folder_resume_retry_send::send(shared, ticket, id).await {
            tracing::debug!(error = %error, "folder retry ended before an attempt");
        }
    });
}

pub(crate) async fn discard(
    shared: &Arc<RuntimeShared>,
    id: FolderResumeId,
    role: TransferDirection,
) -> Result<DiscardOutcome, CoreError> {
    let unavailable = || TransferError::Io("no retained folder with that ID".into());
    if role == TransferDirection::Inbound {
        let root = shared
            .get_or_open_receive_root()
            .await?
            .ok_or_else(|| TransferError::Io("receive root unavailable".into()))?;
        let mut owned = shared.retained_folder_resumes.lock().await;
        let key = owned
            .iter()
            .find(|(_, claim)| claim.record.commitment.id == id)
            .map(|(key, _)| key.clone())
            .ok_or_else(unavailable)?;
        let claim = owned.remove(&key).expect("matched retained folder");
        drop(owned);
        return Ok(crate::folder_resume_retained::discard_claim(shared, root, claim).await);
    }

    let _guard = SenderRetryGuard::claim_folder(shared, id)
        .ok_or_else(|| TransferError::Io("a retry is in progress; cancel it first".into()))?;
    let profile = shared
        .config
        .resume_state_dir
        .clone()
        .ok_or_else(unavailable)?;
    let local = shared.identity.device_id();
    tokio::task::spawn_blocking(move || {
        let store = SenderResumeStore::open(&profile)?;
        match store.read_folder(id)? {
            Some(record) if record.commitment.sender == local => store.remove_folder(id),
            _ => Err(unavailable()),
        }
    })
    .await
    .map_err(|error| TransferError::Io(format!("folder discard worker failed: {error}")))??;
    Ok(DiscardOutcome::Completed)
}
