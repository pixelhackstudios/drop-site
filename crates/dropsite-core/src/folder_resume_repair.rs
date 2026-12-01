use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use dropsite_protocol::folder_resume::{
    FolderResumeFileRepair, FolderResumeId, FolderResumeMessage,
};
use dropsite_protocol::{FolderMessage, TransferCancelReason};
use dropsite_transfers::{
    BlockingIoTracker, BudgetedFolderManifest, DirHandleCache, DurabilityLevel,
    FolderResumeCatalog, FolderResumePayload, FolderResumeReceiverRecord, FolderResumeSendFile,
    ScannedFolderPlan, StagedFolderTransfer, TransferDataSink, TransferDataSource, TransferError,
};
use dropsite_transport::{IrohRecvStream, IrohSendStream};

use crate::CoreError;
use crate::folder_resume_initial::{InitialFolderResumeIo, preparation_timeout};
use crate::folder_wire::BudgetedFolderFrame;
use crate::transfer_io::{IrohTransferSink, IrohTransferSource};
use crate::transfer_state::TransferState;

pub(crate) struct RepairProgress {
    pub cancellation: Arc<AtomicBool>,
    pub tracker: Arc<BlockingIoTracker>,
    pub bytes: Arc<AtomicU64>,
    pub activity: Arc<AtomicU64>,
    pub stream_bytes: AtomicU64,
}

impl RepairProgress {
    pub fn new() -> Self {
        Self {
            cancellation: Arc::new(AtomicBool::new(false)),
            tracker: BlockingIoTracker::new(),
            bytes: Arc::new(AtomicU64::new(0)),
            activity: Arc::new(AtomicU64::new(0)),
            stream_bytes: AtomicU64::new(0),
        }
    }

    pub async fn stop(&self) {
        self.cancellation.store(true, Ordering::SeqCst);
        self.tracker.wait_idle().await;
    }
}

struct MeasuredSink<'a>(
    IrohTransferSink<'a>,
    &'a AtomicU64,
    #[cfg(test)] Option<Arc<dyn Fn() + Send + Sync>>,
);

impl TransferDataSink for MeasuredSink<'_> {
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), TransferError> {
        self.0.write_all(buf).await?;
        self.1.fetch_add(buf.len() as u64, Ordering::Relaxed);
        #[cfg(test)]
        if let Some(hook) = self.2.take() {
            hook();
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), TransferError> {
        self.0.finish()
    }
}

struct MeasuredSource<'a>(IrohTransferSource<'a>, &'a AtomicU64);

#[derive(Default)]
struct RepairOrder {
    first: Option<usize>,
    last_ordered: Option<usize>,
}

impl RepairOrder {
    fn accept(&mut self, index: usize) -> bool {
        if self.first == Some(index) || self.last_ordered.is_some_and(|last| index <= last) {
            return false;
        }
        if self.first.is_none() {
            self.first = Some(index);
        } else {
            self.last_ordered = Some(index);
        }
        true
    }
}

impl TransferDataSource for MeasuredSource<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransferError> {
        let count = self.0.read(buf).await?;
        self.1
            .fetch_add(count.unwrap_or(0) as u64, Ordering::Relaxed);
        Ok(count)
    }
}

pub(crate) async fn send(
    io: &mut InitialFolderResumeIo<'_>,
    data: &mut IrohSendStream,
    id: FolderResumeId,
    record: &dropsite_transfers::SenderFolderResumeRecord,
    plan: Arc<ScannedFolderPlan>,
    mut catalog: FolderResumeCatalog,
    progress: &RepairProgress,
) -> Result<(), TransferState> {
    let mut sink = MeasuredSink(
        IrohTransferSink(data),
        &progress.stream_bytes,
        #[cfg(test)]
        io.shared.config.during_folder_retry_send.clone(),
    );
    let budgets = &io.shared.budgets;
    let wait = preparation_timeout(&record.commitment.offer);
    let mut cache = DirHandleCache::new();
    let mut order = RepairOrder::default();
    loop {
        let (frame, permit) = io.read(wait).await?;
        let repair = match frame.message {
            FolderResumeMessage::RepairsDone { id: done } if id == done => break,
            FolderResumeMessage::Repair(repair) => repair,
            _ => return Err(io.abort(TransferCancelReason::ProtocolError).await),
        };
        let Some(index) = usize::try_from(repair.index)
            .ok()
            .filter(|&i| i < plan.files().len())
        else {
            return Err(io.abort(TransferCancelReason::ProtocolError).await);
        };
        if repair
            .validate_for(id, repair.index, plan.files()[index].size)
            .is_err()
            || !order.accept(index)
        {
            return Err(io.abort(TransferCancelReason::ProtocolError).await);
        }
        let task = tokio::task::spawn_blocking({
            let token = progress.tracker.begin();
            let plan = plan.clone();
            let budgets = budgets.clone();
            let free_space = io.shared.free_space.clone();
            let receive_dir = io.shared.config.receive_dir.clone();
            let cancel = progress.cancellation.clone();
            let activity = progress.activity.clone();
            move || {
                let _token = token;
                let mut root = [[0; 32]];
                catalog.read_roots(index as u64, &mut root)?;
                let file = FolderResumeSendFile::prepare(
                    plan,
                    index,
                    root[0],
                    &mut cache,
                    &budgets,
                    free_space.as_ref(),
                    receive_dir.as_deref(),
                    &cancel,
                    &activity,
                )?;
                Ok::<_, TransferError>((catalog, cache, file))
            }
        });
        let (next_catalog, next_cache, file) = blocking(task).await?;
        catalog = next_catalog;
        cache = next_cache;
        file.send(
            &repair.ranges,
            &mut sink,
            budgets,
            progress.cancellation.clone(),
            progress.activity.clone(),
            progress.tracker.clone(),
        )
        .await
        .map_err(state)?;
        progress.bytes.fetch_add(
            repair
                .ranges
                .iter()
                .map(|range| range.end - range.start)
                .sum(),
            Ordering::Relaxed,
        );
        drop(permit);
    }

    let token = progress.tracker.begin();
    let budgets = budgets.clone();
    let cancel = progress.cancellation.clone();
    let identity = record.source_identity_digest;
    blocking(tokio::task::spawn_blocking(move || {
        let _token = token;
        if dropsite_transfers::folder_source_identity_digest(&plan, &budgets, &cancel)? != identity
        {
            return Err(TransferError::SourceMutated(
                "source identity changed during repair".into(),
            ));
        }
        Ok(())
    }))
    .await?;
    sink.finish().map_err(state)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn receive(
    io: &mut InitialFolderResumeIo<'_>,
    data: &mut IrohRecvStream,
    staged: Arc<StagedFolderTransfer>,
    record: Arc<FolderResumeReceiverRecord>,
    manifest: Arc<BudgetedFolderManifest>,
    mut catalog: FolderResumeCatalog,
    progress: &RepairProgress,
) -> Result<DurabilityLevel, TransferState> {
    let budgets = &io.shared.budgets;
    let mut source = MeasuredSource(IrohTransferSource(data), &progress.stream_bytes);
    let pending = blocking(tokio::task::spawn_blocking({
        let token = progress.tracker.begin();
        let staged = staged.clone();
        let budgets = budgets.clone();
        move || {
            let _token = token;
            FolderResumePayload::pending_index(&staged, &budgets)
        }
    }))
    .await?;
    let count = manifest.files().len() as u64;
    if pending.is_some_and(|index| index >= count) {
        return Err(io.abort(TransferCancelReason::IntegrityFailed).await);
    }
    for index in pending
        .into_iter()
        .chain((0..count).filter(|&index| Some(index) != pending))
    {
        let task = tokio::task::spawn_blocking({
            let token = progress.tracker.begin();
            let staged = staged.clone();
            let record = record.clone();
            let manifest = manifest.clone();
            let budgets = budgets.clone();
            let cancel = progress.cancellation.clone();
            let activity = progress.activity.clone();
            move || {
                let result = (|| {
                    if pending != Some(index)
                        && FolderResumePayload::verify_complete(
                            &staged,
                            &manifest,
                            &mut catalog,
                            index as usize,
                            &budgets,
                            || {
                                activity.fetch_add(1, Ordering::Relaxed);
                                cancel.load(Ordering::Relaxed)
                            },
                        )?
                    {
                        return Ok((catalog, None));
                    }
                    let file = FolderResumePayload::open(
                        staged,
                        &record,
                        &manifest,
                        &mut catalog,
                        index as usize,
                        &budgets,
                    )?;
                    let ranges = file.missing_ranges(&budgets, &cancel)?;
                    Ok((catalog, Some((file, ranges))))
                })();
                Ok::<_, TransferError>((result, token))
            }
        });
        let (prepared, token) = receive_until_terminal(io, blocking(task)).await?;
        let (next_catalog, repair) = prepared.map_err(state)?;
        drop(token);
        catalog = next_catalog;
        progress.activity.fetch_add(1, Ordering::Relaxed);
        if let Some((mut file, ranges)) = repair {
            if !ranges.is_empty() || manifest.files()[index as usize].size == 0 {
                write_repair_control(
                    io,
                    FolderResumeMessage::Repair(FolderResumeFileRepair {
                        id: record.commitment.id,
                        index,
                        ranges: ranges.clone(),
                    }),
                )
                .await?;
                let payload = file.receive(
                    &mut source,
                    &ranges,
                    budgets,
                    progress.cancellation.clone(),
                    progress.bytes.clone(),
                    progress.tracker.clone(),
                );
                receive_until_terminal(io, async { payload.await.map_err(state) }).await?;
            }
            let token = progress.tracker.begin();
            let budgets = budgets.clone();
            let cancel = progress.cancellation.clone();
            let activity = progress.activity.clone();
            blocking(tokio::task::spawn_blocking(move || {
                let _token = token;
                file.finish(&budgets, || {
                    activity.fetch_add(1, Ordering::Relaxed);
                    cancel.load(Ordering::Relaxed)
                })
            }))
            .await?;
        }
    }
    write_repair_control(
        io,
        FolderResumeMessage::RepairsDone {
            id: record.commitment.id,
        },
    )
    .await?;
    let mut check = [0_u8; 1];
    let end =
        receive_until_terminal(io, async { source.read(&mut check).await.map_err(state) }).await?;
    match end {
        // The proof's earlier flush level is unavailable after restart.
        None => Ok(DurabilityLevel::FileFlushedDirectorySyncUnavailable),
        Some(_) => Err(io.abort(TransferCancelReason::IntegrityFailed).await),
    }
}

async fn write_repair_control(
    io: &mut InitialFolderResumeIo<'_>,
    message: FolderResumeMessage,
) -> Result<(), TransferState> {
    let result = io.write(message).await;
    if matches!(result, Err(TransferState::Failed { .. })) {
        let frame = io
            .recv
            .next_frame_with_timeout(Duration::from_millis(400))
            .await;
        if let Some(terminal) = remote_terminal(io, frame).await {
            return Err(terminal);
        }
    }
    result
}

pub(crate) async fn receive_until_terminal<T>(
    io: &mut InitialFolderResumeIo<'_>,
    operation: impl Future<Output = Result<T, TransferState>>,
) -> Result<T, TransferState> {
    tokio::pin!(operation);
    tokio::select! {
        biased;
        frame = io.recv.next_frame() => {
            if let Some(terminal) = remote_terminal(io, frame).await {
                return Err(terminal);
            }
            operation.await
        }
        result = &mut operation => {
            if result.is_err() {
                let frame = io.recv.next_frame_with_timeout(Duration::from_millis(400)).await;
                if let Some(terminal) = remote_terminal(io, frame).await {
                    return Err(terminal);
                }
            }
            result
        }
    }
}

async fn remote_terminal(
    io: &mut InitialFolderResumeIo<'_>,
    frame: Result<BudgetedFolderFrame, CoreError>,
) -> Option<TransferState> {
    match frame {
        Ok(frame) => match frame.msg {
            FolderMessage::Cancel(cancel) if cancel.transfer_id == io.key.transfer_id => {
                Some(TransferState::Cancelled {
                    reason: format!("{:?}", cancel.reason),
                })
            }
            _ => Some(io.abort(TransferCancelReason::ProtocolError).await),
        },
        Err(CoreError::Protocol(_)) => Some(io.abort(TransferCancelReason::ProtocolError).await),
        Err(_) => None,
    }
}

pub(crate) async fn blocking<T>(
    job: tokio::task::JoinHandle<Result<T, TransferError>>,
) -> Result<T, TransferState> {
    job.await
        .map_err(|error| TransferState::Failed {
            reason: format!("folder resume worker failed: {error}"),
        })?
        .map_err(state)
}

pub(crate) fn state(error: TransferError) -> TransferState {
    let reason = match error {
        TransferError::SourceMutated(_) => Some(TransferCancelReason::SourceMutated),
        TransferError::IntegrityMismatch(_) => Some(TransferCancelReason::IntegrityFailed),
        TransferError::Protocol(_) => Some(TransferCancelReason::ProtocolError),
        _ => None,
    };
    if let Some(reason) = reason {
        return TransferState::Cancelled {
            reason: format!("{reason:?}"),
        };
    }
    TransferState::Failed {
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod review_order_tests {
    use super::RepairOrder;

    #[test]
    fn replayed_and_reordered_repairs_are_rejected() {
        let mut order = RepairOrder::default();
        assert!(order.accept(4)); // pending file may precede manifest order
        assert!(order.accept(1));
        assert!(!order.accept(1));
        assert!(!order.accept(4));
        assert!(order.accept(3));
        assert!(!order.accept(2));
        assert!(order.accept(5));
    }
}
