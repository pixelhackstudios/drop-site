//! Bounded Bao response decoding into durable receiver checkpoints.

use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bao_tree::io::fsm::{ResponseDecoder, ResponseDecoderNext};
use bao_tree::io::sync::WriteAt;
use bao_tree::io::{BaoContentItem, DecodeError};
use bao_tree::{BaoTree, ChunkNum, ChunkRanges};
use bytes::Bytes;
use cap_std::fs::Dir;

use crate::bao_slab::{BlockingIoTracker, DEFAULT_SLAB_BYTES, SlabStreamReader};
use crate::resume_checkpoint::{
    ResumeProofFile, SingleFileResumeCheckpoint, persist_single_file_resume_checkpoint,
};
use crate::{
    BAO_BLOCK_SIZE, BufferPoolPermit, ResourceBudgetManager, StagedTransfer, TransferDataSource,
    TransferError,
};
use dropsite_protocol::file_resume::{MissingFileRange, validate_file_resume_ranges};

const CHECKPOINT_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Owner decision D3: checkpoint at 4 MiB or when the oldest authenticated
/// unpersisted leaf is this old, whichever comes first. The age is a
/// wall-clock deadline, so pending data is persisted during a stall too.
pub const CHECKPOINT_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(2);
const MAX_PENDING_PARENTS: usize = 4096;
pub const RESUME_RECEIVE_BUFFER_BYTES: usize =
    CHECKPOINT_BATCH_BYTES + DEFAULT_SLAB_BYTES + MAX_PENDING_PARENTS * 64;

struct PendingBatch {
    leaves: Vec<(u64, Bytes)>,
    parents: Vec<(u64, [u8; 64])>,
    payload_bytes: usize,
    high_water: u64,
    /// When the first authenticated leaf of this batch was buffered.
    first_leaf_at: Option<std::time::Instant>,
}

impl PendingBatch {
    fn new(previous_high_water: u64) -> Self {
        Self {
            leaves: Vec::new(),
            parents: Vec::new(),
            payload_bytes: 0,
            high_water: previous_high_water,
            first_leaf_at: None,
        }
    }

    /// Only a batch holding authenticated payload is ever persisted, so a
    /// checkpoint is never empty and always advances the durable prefix.
    fn due(&self) -> bool {
        self.payload_bytes >= CHECKPOINT_BATCH_BYTES
            || self
                .first_leaf_at
                .is_some_and(|first| first.elapsed() >= CHECKPOINT_MAX_AGE)
    }

    fn is_empty(&self) -> bool {
        self.leaves.is_empty() && self.parents.is_empty()
    }
}

pub(crate) struct BaoCheckpointTarget<'a> {
    pub payload: &'a File,
    pub proof: Option<&'a File>,
    pub directory: &'a Dir,
}

pub(crate) trait BaoCheckpoint: Clone + Send + 'static {
    fn total_and_root(&self) -> (u64, [u8; 32]);
    fn prefix(&self) -> u64;
    fn advance(&mut self, prefix: u64);
    fn persist(
        &self,
        target: &BaoCheckpointTarget<'_>,
        budgets: &ResourceBudgetManager,
    ) -> Result<(), TransferError>;
}

impl BaoCheckpoint for SingleFileResumeCheckpoint {
    fn total_and_root(&self) -> (u64, [u8; 32]) {
        (self.commitment.total_bytes, self.commitment.bao_root)
    }

    fn prefix(&self) -> u64 {
        self.checkpointed_prefix
    }

    fn advance(&mut self, prefix: u64) {
        self.checkpointed_prefix = prefix;
    }

    fn persist(
        &self,
        target: &BaoCheckpointTarget<'_>,
        budgets: &ResourceBudgetManager,
    ) -> Result<(), TransferError> {
        persist_single_file_resume_checkpoint(
            target.directory,
            target.payload,
            target.proof.ok_or_else(missing_proof)?,
            self,
            budgets,
        )?;
        Ok(())
    }
}

/// Decode only the negotiated missing ranges. Each Bao leaf is authenticated
/// before buffering, and a checkpoint records no bytes until its payload,
/// proof, record, and directory have been synchronized in order.
#[allow(clippy::too_many_arguments)]
pub async fn stream_recv_resume_verified<S: TransferDataSource>(
    source: &mut S,
    staged: &StagedTransfer,
    proof: &ResumeProofFile,
    record: &mut SingleFileResumeCheckpoint,
    ranges: &[MissingFileRange],
    budgets: &ResourceBudgetManager,
    cancel: Arc<AtomicBool>,
    payload_received: Arc<AtomicU64>,
    tracker: Arc<BlockingIoTracker>,
) -> Result<(), TransferError> {
    stream_bao_checkpointed(
        source,
        BaoCheckpointTarget {
            payload: &staged.payload_file,
            proof: Some(&proof.file),
            directory: &staged.transfer_dir,
        },
        record,
        ranges,
        budgets,
        cancel,
        payload_received,
        tracker,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_bao_checkpointed<S: TransferDataSource, C: BaoCheckpoint>(
    source: &mut S,
    target: BaoCheckpointTarget<'_>,
    record: &mut C,
    ranges: &[MissingFileRange],
    budgets: &ResourceBudgetManager,
    cancel: Arc<AtomicBool>,
    payload_received: Arc<AtomicU64>,
    tracker: Arc<BlockingIoTracker>,
) -> Result<(), TransferError> {
    let (total, root) = record.total_and_root();
    validate_file_resume_ranges(total, ranges)?;
    if total == 0 && root != *blake3::hash(&[]).as_bytes() {
        return Err(TransferError::IntegrityMismatch(
            "empty resume Bao root mismatch".into(),
        ));
    }
    let memory = Arc::new(budgets.try_reserve_buffer_bytes(RESUME_RECEIVE_BUFFER_BYTES)?);
    let mut requested = ChunkRanges::empty();
    for range in ranges {
        requested.union_with(&ChunkRanges::from(
            ChunkNum::full_chunks(range.start)..ChunkNum::chunks(range.end),
        ));
    }
    let tree = BaoTree::new(total, BAO_BLOCK_SIZE);
    let reader = SlabStreamReader::new(source, DEFAULT_SLAB_BYTES, cancel.clone());
    let mut decoder = ResponseDecoder::new(blake3::Hash::from(root), requested, tree, reader);
    let mut pending = PendingBatch::new(record.prefix());
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        // Await the next item; while waiting, persist authenticated data that
        // reaches the age trigger, so a stalled stream still checkpoints.
        let next = decoder.next();
        tokio::pin!(next);
        let step = loop {
            let Some(due_at) = pending
                .first_leaf_at
                .map(|first| first + CHECKPOINT_MAX_AGE)
            else {
                break (&mut next).await;
            };
            tokio::select! {
                biased;
                step = &mut next => break step,
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(due_at)) => {
                    let batch = std::mem::replace(&mut pending, PendingBatch::new(0));
                    flush_batch(&target, record, budgets, &tracker, memory.clone(), batch)
                        .await?;
                    pending = PendingBatch::new(record.prefix());
                }
            }
        };
        match step {
            ResponseDecoderNext::More((next, item)) => {
                decoder = next;
                match item {
                    Ok(BaoContentItem::Parent(parent)) => {
                        let Some(index) = tree.pre_order_offset(parent.node) else {
                            continue;
                        };
                        let offset = index.checked_mul(64).ok_or_else(|| {
                            TransferError::IntegrityMismatch("Bao proof offset overflow".into())
                        })?;
                        if offset
                            .checked_add(64)
                            .is_none_or(|end| end > tree.outboard_size())
                        {
                            return Err(TransferError::IntegrityMismatch(
                                "Bao proof offset exceeds outboard".into(),
                            ));
                        }
                        if pending.parents.len() >= MAX_PENDING_PARENTS {
                            return Err(TransferError::BudgetExceeded(
                                "resume proof batch exceeds parent bound".into(),
                            ));
                        }
                        let mut pair = [0; 64];
                        pair[..32].copy_from_slice(parent.pair.0.as_bytes());
                        pair[32..].copy_from_slice(parent.pair.1.as_bytes());
                        pending.parents.push((offset, pair));
                    }
                    Ok(BaoContentItem::Leaf(leaf)) => {
                        let end =
                            leaf.offset
                                .checked_add(leaf.data.len() as u64)
                                .ok_or_else(|| {
                                    TransferError::IntegrityMismatch(
                                        "Bao leaf offset overflow".into(),
                                    )
                                })?;
                        if end > total {
                            return Err(TransferError::IntegrityMismatch(
                                "Bao leaf exceeds committed size".into(),
                            ));
                        }
                        pending.high_water = pending.high_water.max(end);
                        pending.payload_bytes += leaf.data.len();
                        payload_received.fetch_add(leaf.data.len() as u64, Ordering::Relaxed);
                        pending.leaves.push((leaf.offset, leaf.data));
                        pending
                            .first_leaf_at
                            .get_or_insert_with(std::time::Instant::now);
                        if pending.due() {
                            flush_batch(
                                &target,
                                record,
                                budgets,
                                &tracker,
                                memory.clone(),
                                pending,
                            )
                            .await?;
                            pending = PendingBatch::new(record.prefix());
                        }
                    }
                    Err(DecodeError::ParentHashMismatch(_))
                    | Err(DecodeError::LeafHashMismatch(_)) => {
                        return Err(TransferError::IntegrityMismatch(
                            "resume Bao authentication failed".into(),
                        ));
                    }
                    Err(_) if cancel.load(Ordering::Relaxed) => {
                        return Err(TransferError::Cancelled);
                    }
                    Err(_) => return Err(TransferError::ResumeInterrupted),
                }
            }
            ResponseDecoderNext::Done(reader) => {
                // Completion still requires clean EOF, but the final batch is
                // already authenticated: honor the deadline while waiting.
                let eof = reader.verify_clean_eof();
                tokio::pin!(eof);
                let clean = loop {
                    let Some(due_at) = pending
                        .first_leaf_at
                        .map(|first| first + CHECKPOINT_MAX_AGE)
                    else {
                        break (&mut eof).await;
                    };
                    tokio::select! {
                        biased;
                        clean = &mut eof => break clean,
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(due_at)) => {
                            let batch = std::mem::replace(&mut pending, PendingBatch::new(0));
                            flush_batch(&target, record, budgets, &tracker, memory.clone(), batch)
                                .await?;
                            pending = PendingBatch::new(record.prefix());
                        }
                    }
                };
                if let Err(error) = clean {
                    return Err(match error {
                        TransferError::Io(_) => TransferError::ResumeInterrupted,
                        other => other,
                    });
                }
                if !pending.is_empty() {
                    flush_batch(&target, record, budgets, &tracker, memory.clone(), pending)
                        .await?;
                }
                return Ok(());
            }
        }
    }
}

async fn flush_batch<C: BaoCheckpoint>(
    target: &BaoCheckpointTarget<'_>,
    record: &mut C,
    budgets: &ResourceBudgetManager,
    tracker: &Arc<BlockingIoTracker>,
    memory: Arc<BufferPoolPermit>,
    pending: PendingBatch,
) -> Result<(), TransferError> {
    let payload_permit = budgets.try_acquire_open_file()?;
    let payload = target
        .payload
        .try_clone()
        .map_err(|e| TransferError::Io(format!("clone resume payload failed: {e}")))?;
    let proof = target
        .proof
        .map(|proof| {
            let permit = budgets.try_acquire_open_file()?;
            let proof = proof.try_clone().map_err(|error| {
                TransferError::Io(format!("clone resume proof failed: {error}"))
            })?;
            Ok::<_, TransferError>((proof, permit))
        })
        .transpose()?;
    let dir_permit = budgets.try_acquire_open_file()?;
    let dir = target
        .directory
        .try_clone()
        .map_err(|e| TransferError::Io(format!("clone resume directory failed: {e}")))?;
    let mut next_record = record.clone();
    next_record.advance(pending.high_water);
    let budgets = budgets.clone();
    let worker_token = tracker.begin();
    tokio::task::spawn_blocking(move || {
        let _worker = worker_token;
        let _memory = memory;
        let _handles = (payload_permit, dir_permit);
        let mut payload = payload;
        let mut proof = proof;
        for (offset, data) in pending.leaves {
            payload.write_all_at(offset, &data).map_err(|e| {
                TransferError::Io(format!("write verified resume payload failed: {e}"))
            })?;
        }
        for (offset, pair) in pending.parents {
            let (proof, _) = proof.as_mut().ok_or_else(missing_proof)?;
            proof.write_all_at(offset, &pair).map_err(|e| {
                TransferError::Io(format!("write verified resume proof failed: {e}"))
            })?;
        }
        next_record.persist(
            &BaoCheckpointTarget {
                directory: &dir,
                payload: &payload,
                proof: proof.as_ref().map(|(proof, _)| proof),
            },
            &budgets,
        )?;
        Ok::<_, TransferError>(next_record)
    })
    .await
    .map_err(|e| TransferError::Io(format!("resume checkpoint worker failed: {e}")))
    .and_then(|result| result)
    .map(|next| {
        *record = next;
    })
}

fn missing_proof() -> TransferError {
    TransferError::IntegrityMismatch("missing expected resume proof file".into())
}
