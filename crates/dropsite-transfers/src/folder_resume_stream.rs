//! The initial payload uses the same file segments and durable checkpoints as a repair.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dropsite_protocol::file_resume::MissingFileRange;
use dropsite_protocol::{
    FolderDataHeader, MAX_FOLDER_DATA_HEADER_BYTES, PROTOCOL_VERSION_V2, TransferId,
    encode_cde_bounded,
};

use crate::platform::{DurabilityLevel, combine_durability};
use crate::{
    BlockingIoTracker, BudgetedFolderManifest, DirHandleCache, FolderResumeCatalog,
    FolderResumePayload, FolderResumeReceiverRecord, FolderResumeSendFile, FolderSendProgress,
    FreeSpaceProvider, ResourceBudgetManager, ScannedFolderPlan, StagedFolderTransfer,
    TransferDataSink, TransferDataSource, TransferError,
};

#[allow(clippy::too_many_arguments)]
pub async fn stream_send_folder_resume_initial<S: TransferDataSink>(
    sink: &mut S,
    tid: TransferId,
    plan: Arc<ScannedFolderPlan>,
    mut catalog: FolderResumeCatalog,
    budgets: ResourceBudgetManager,
    free_space: Arc<dyn FreeSpaceProvider>,
    receive_dir: Option<std::path::PathBuf>,
    cancel: Arc<AtomicBool>,
    progress: FolderSendProgress,
    stream_bytes: Arc<AtomicU64>,
    tracker: Arc<BlockingIoTracker>,
) -> Result<[u8; 32], TransferError> {
    write_folder_resume_data_header(sink, tid).await?;
    let mut cache = DirHandleCache::new();
    let tree_root = catalog.tree_root();

    for (index, entry) in plan.files().iter().enumerate() {
        let plan = plan.clone();
        let budgets_worker = budgets.clone();
        let free_space = free_space.clone();
        let receive_dir = receive_dir.clone();
        let cancel_worker = cancel.clone();
        let hashed = progress.prep_file_hashed_bytes.clone();
        progress.publish_prep(index as u64, 0);
        let token = tracker.begin();
        let (next_catalog, next_cache, file) = tokio::task::spawn_blocking(move || {
            let _token = token;
            let mut root = [[0; 32]];
            catalog.read_roots(index as u64, &mut root)?;
            let file = FolderResumeSendFile::prepare(
                plan,
                index,
                root[0],
                &mut cache,
                &budgets_worker,
                free_space.as_ref(),
                receive_dir.as_deref(),
                &cancel_worker,
                &hashed,
            )?;
            Ok::<_, TransferError>((catalog, cache, file))
        })
        .await
        .map_err(worker_error)??;
        catalog = next_catalog;
        cache = next_cache;
        file.send(
            &full_range(entry.size),
            sink,
            &budgets,
            cancel.clone(),
            stream_bytes.clone(),
            tracker.clone(),
        )
        .await?;
        progress
            .payload_bytes_sent
            .fetch_add(entry.size, Ordering::Relaxed);
    }
    drop(cache);
    drop(catalog);
    let token = tracker.begin();
    tokio::task::spawn_blocking(move || {
        let _token = token;
        plan.audit_unchanged(&budgets, &cancel, |count| {
            progress.entries_audited.store(count, Ordering::Relaxed);
        })
    })
    .await
    .map_err(worker_error)??;
    sink.finish()?;
    Ok(tree_root)
}

/// Read a sequence of full-file segments from a newly committed stage.
/// The caller has already validated and consumed `FolderDataHeader`.
#[allow(clippy::too_many_arguments)]
pub async fn stream_recv_folder_resume_initial<S: TransferDataSource>(
    source: &mut S,
    record: Arc<FolderResumeReceiverRecord>,
    manifest: Arc<BudgetedFolderManifest>,
    staged: Arc<StagedFolderTransfer>,
    mut catalog: FolderResumeCatalog,
    budgets: ResourceBudgetManager,
    mut durability: DurabilityLevel,
    cancel: Arc<AtomicBool>,
    payload_received: Arc<AtomicU64>,
    tracker: Arc<BlockingIoTracker>,
) -> Result<DurabilityLevel, TransferError> {
    for (index, entry) in manifest.files().iter().enumerate() {
        let staged = staged.clone();
        let record = record.clone();
        let manifest = manifest.clone();
        let budgets_worker = budgets.clone();
        let token = tracker.begin();
        let (prepared, token) = tokio::task::spawn_blocking(move || {
            let prepared = (|| {
                if FolderResumePayload::pending_index(&staged, &budgets_worker)?.is_some() {
                    return Err(TransferError::IntegrityMismatch(
                        "initial folder payload found a preexisting file checkpoint".into(),
                    ));
                }
                let file = FolderResumePayload::open(
                    staged,
                    &record,
                    &manifest,
                    &mut catalog,
                    index,
                    &budgets_worker,
                )?;
                Ok((catalog, file))
            })();
            (prepared, token)
        })
        .await
        .map_err(worker_error)?;
        let (next_catalog, mut file) = prepared?;
        drop(token);
        catalog = next_catalog;
        file.receive(
            source,
            &full_range(entry.size),
            &budgets,
            cancel.clone(),
            payload_received.clone(),
            tracker.clone(),
        )
        .await?;
        let budgets = budgets.clone();
        let cancel = cancel.clone();
        let token = tracker.begin();
        let file_durability = tokio::task::spawn_blocking(move || {
            let _token = token;
            file.finish(&budgets, || cancel.load(Ordering::Relaxed))
        })
        .await
        .map_err(worker_error)??;
        durability = combine_durability(durability, file_durability);
    }
    match source.read(&mut [0; 1]).await {
        Ok(None) => Ok(durability),
        Ok(Some(_)) => Err(TransferError::IntegrityMismatch(
            "extra data after the final folder segment".into(),
        )),
        Err(TransferError::Io(_)) => Err(TransferError::ResumeInterrupted),
        Err(error) => Err(error),
    }
}

pub async fn write_folder_resume_data_header<S: TransferDataSink>(
    sink: &mut S,
    tid: TransferId,
) -> Result<(), TransferError> {
    let header = encode_cde_bounded(
        &FolderDataHeader {
            version: PROTOCOL_VERSION_V2,
            transfer_id: tid,
        },
        MAX_FOLDER_DATA_HEADER_BYTES,
    )?;
    sink.write_all(&(header.len() as u32).to_be_bytes()).await?;
    sink.write_all(&header).await?;
    Ok(())
}

fn full_range(total: u64) -> Vec<MissingFileRange> {
    if total == 0 {
        Vec::new()
    } else {
        vec![MissingFileRange {
            start: 0,
            end: total,
        }]
    }
}

fn worker_error(error: tokio::task::JoinError) -> TransferError {
    TransferError::Io(format!("folder resume payload worker: {error}"))
}
