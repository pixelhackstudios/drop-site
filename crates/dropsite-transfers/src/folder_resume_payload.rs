//! The one active Bao proof for an exclusively owned folder stage.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use cap_std::fs::Dir;
use dropsite_protocol::file_resume::{MissingFileRange, validate_file_resume_ranges};
use dropsite_protocol::folder_resume::FolderResumeId;
use dropsite_protocol::{decode_canonical_bounded, encode_cde_bounded};
use serde::{Deserialize, Serialize};

use crate::folder_confinement::open_staged_subdir;
use crate::folder_resume_segment::SegmentSource;
use crate::platform::{
    DurabilityLevel, OpenRwOutcome, open_child_file_nofollow, open_child_file_rw_nofollow,
    sync_dir_handle, sync_file_durable_level,
};
use crate::resume_checkpoint::persist_bao_checkpoint;
use crate::resume_stream::{BaoCheckpoint, BaoCheckpointTarget, stream_bao_checkpointed};
use crate::resume_verify::RetainedBao;
use crate::{
    BlockingIoTracker, BudgetedFolderManifest, FolderResumeCatalog, FolderResumeReceiverRecord,
    OpenFilePermit, ResourceBudgetManager, StagedFolderTransfer, TransferDataSource, TransferError,
    ValidatedRelPath, expected_outboard_bytes,
};

pub(crate) const PROGRESS: &str = "folder-progress.cbor";
pub(crate) const PROGRESS_TEMP: &str = "folder-progress.tmp";
pub(crate) const PROOF: &str = "folder-proof.part";
const MAX_PROGRESS_BYTES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FolderFileCheckpoint {
    id: FolderResumeId,
    index: u64,
    total: u64,
    #[serde(with = "serde_bytes")]
    root: [u8; 32],
    prefix: u64,
}

impl BaoCheckpoint for FolderFileCheckpoint {
    fn total_and_root(&self) -> (u64, [u8; 32]) {
        (self.total, self.root)
    }

    fn prefix(&self) -> u64 {
        self.prefix
    }

    fn advance(&mut self, prefix: u64) {
        self.prefix = prefix;
    }

    fn persist(
        &self,
        target: &BaoCheckpointTarget<'_>,
        budgets: &ResourceBudgetManager,
    ) -> Result<(), TransferError> {
        // A single Bao group has no partial proof to preserve. Once written
        // and flushed, the whole file can be checked against its catalog root.
        let Some(proof) = target.proof else {
            sync_file_durable_level(target.payload)?;
            return Ok(());
        };
        let encoded = encode_cde_bounded(self, MAX_PROGRESS_BYTES)?;
        persist_bao_checkpoint(
            target.directory,
            target.payload,
            proof,
            (PROGRESS, PROGRESS_TEMP),
            &encoded,
            self.prefix,
            budgets,
        )?;
        Ok(())
    }
}

/// Keeps the stage's liveness lock alive through payload and checkpoint I/O.
/// A transfer processes one file checkpoint at a time.
pub struct FolderResumePayload {
    stage_use: FolderPayloadStageUse,
    payload: File,
    proof: Option<File>,
    checkpoint: FolderFileCheckpoint,
    _permits: (OpenFilePermit, Option<OpenFilePermit>),
}

struct FolderPayloadStageUse(Arc<StagedFolderTransfer>);

impl Drop for FolderPayloadStageUse {
    fn drop(&mut self) {
        self.0.resume_payload_active.store(false, Ordering::Release);
    }
}

impl FolderResumePayload {
    pub fn pending_index(
        staged: &StagedFolderTransfer,
        budgets: &ResourceBudgetManager,
    ) -> Result<Option<u64>, TransferError> {
        Ok(load_progress(&staged.transfer_dir, budgets)?.map(|record| record.index))
    }

    /// Reuse a whole staged file only after rehashing its bytes. A pending
    /// checkpoint must be repaired and retired first. Run on a blocking worker.
    pub fn verify_complete(
        staged: &StagedFolderTransfer,
        manifest: &BudgetedFolderManifest,
        catalog: &mut FolderResumeCatalog,
        index: usize,
        budgets: &ResourceBudgetManager,
        is_cancelled: impl Fn() -> bool,
    ) -> Result<bool, TransferError> {
        let entry = manifest.files().get(index).ok_or_else(invalid_progress)?;
        let mut root = [[0; 32]];
        catalog.read_roots(index as u64, &mut root)?;
        let parent = staged_parent(staged, &entry.path, budgets)?;
        let dir = parent.as_ref().map_or(&staged.tree_dir, |(dir, _)| dir);
        let name = entry.path.file_name();
        let _permit = budgets.try_acquire_open_file()?;
        match dir.symlink_metadata(name) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(io_error(error)),
            Ok(_) => {}
        }
        let (mut file, evidence) =
            open_child_file_nofollow(dir, name, Some(staged.tree_identity), true)?;
        if evidence.size != entry.size {
            return Ok(false);
        }
        verify_file(&mut file, entry.size, root[0], budgets, is_cancelled)
    }

    pub fn open(
        staged: Arc<StagedFolderTransfer>,
        record: &FolderResumeReceiverRecord,
        manifest: &BudgetedFolderManifest,
        catalog: &mut FolderResumeCatalog,
        index: usize,
        budgets: &ResourceBudgetManager,
    ) -> Result<Self, TransferError> {
        staged
            .resume_payload_active
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| TransferError::Io("folder checkpoint already open".into()))?;
        let stage_use = FolderPayloadStageUse(staged);
        let staged = &*stage_use.0;
        if staged.staging_key != record.staging_key
            || catalog.tree_root() != record.commitment.tree_root
            || manifest.manifest_hash() != record.commitment.offer.manifest_hash
        {
            return Err(invalid_progress());
        }
        let entry = manifest.files().get(index).ok_or_else(invalid_progress)?;
        let mut root = [[0; 32]];
        catalog.read_roots(index as u64, &mut root)?;
        let mut checkpoint = FolderFileCheckpoint {
            id: record.commitment.id,
            index: index as u64,
            total: entry.size,
            root: root[0],
            prefix: 0,
        };
        let dir = &staged.transfer_dir;
        let recovered = load_progress(dir, budgets)?;
        if let Some(saved) = &recovered {
            checkpoint.prefix = saved.prefix;
            if *saved != checkpoint {
                return Err(invalid_progress());
            }
            validate_prefix(&checkpoint)?;
        }
        let parent = staged_parent(staged, &entry.path, budgets)?;
        let parent_dir = parent.as_ref().map_or(&staged.tree_dir, |(dir, _)| dir);
        let payload_permit = budgets.try_acquire_open_file()?;
        let name = entry.path.file_name();
        let mut restart_file = recovered.is_none();
        let payload = match open_rw(parent_dir, name, false, staged)? {
            Some(payload) => payload,
            None => {
                restart_file = true;
                open_rw(parent_dir, name, true, staged)?.ok_or_else(invalid_progress)?
            }
        };
        let proof_len = expected_outboard_bytes(checkpoint.total);
        if proof_len == 0 && recovered.is_none() {
            payload.set_len(0).map_err(io_error)?;
            sync_dir_handle(parent_dir)?;
            return Ok(Self {
                stage_use,
                payload,
                proof: None,
                checkpoint,
                _permits: (payload_permit, None),
            });
        }
        let proof_permit = budgets.try_acquire_open_file()?;
        let proof = if recovered.is_some() {
            open_rw(dir, PROOF, false, staged)?
        } else {
            unlink_if_present(dir, PROOF)?;
            None
        };
        let proof = match proof {
            Some(proof) => proof,
            None => {
                restart_file = true;
                open_rw(dir, PROOF, true, staged)?.ok_or_else(invalid_progress)?
            }
        };
        let payload_len = payload.metadata().map_err(io_error)?.len();
        if restart_file
            || payload_len > checkpoint.total
            || proof.metadata().map_err(io_error)?.len() != proof_len
        {
            checkpoint.prefix = 0;
            payload.set_len(0).map_err(io_error)?;
            proof.set_len(0).map_err(io_error)?;
            proof.set_len(proof_len).map_err(io_error)?;
        } else if payload_len < checkpoint.prefix {
            checkpoint.prefix = payload_len - payload_len % (16 * 1024);
        }
        sync_dir_handle(parent_dir)?;
        drop(parent);
        let open = Self {
            stage_use,
            payload,
            proof: Some(proof),
            checkpoint,
            _permits: (payload_permit, Some(proof_permit)),
        };
        if recovered.as_ref() != Some(&open.checkpoint) {
            open.checkpoint.persist(&open.target(), budgets)?;
        }
        Ok(open)
    }

    fn target(&self) -> BaoCheckpointTarget<'_> {
        BaoCheckpointTarget {
            payload: &self.payload,
            proof: self.proof.as_ref(),
            directory: &self.stage_use.0.transfer_dir,
        }
    }

    pub fn missing_ranges(
        &self,
        budgets: &ResourceBudgetManager,
        cancel: &AtomicBool,
    ) -> Result<Vec<MissingFileRange>, TransferError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        let Some(proof) = &self.proof else {
            // The caller already checked for a complete authenticated file.
            return Ok((self.checkpoint.total != 0)
                .then_some(MissingFileRange {
                    start: 0,
                    end: self.checkpoint.total,
                })
                .into_iter()
                .collect());
        };
        let _worker = budgets.try_acquire_hash_worker()?;
        let _buffer = budgets.try_reserve_buffer_bytes(64 * 1024)?;
        RetainedBao {
            payload: &self.payload,
            payload_size: self.payload.metadata().map_err(io_error)?.len(),
            proof,
            proof_size: proof.metadata().map_err(io_error)?.len(),
            bao_root: self.checkpoint.root,
            total: self.checkpoint.total,
            checkpointed_prefix: self.checkpoint.prefix,
        }
        .missing_ranges(|| cancel.load(Ordering::Relaxed))
    }

    /// The same authenticated writes and durability ordering as single-file resume.
    /// If the future is dropped, wait for the tracker before releasing the stage.
    pub async fn receive<S: TransferDataSource>(
        &mut self,
        source: &mut S,
        ranges: &[MissingFileRange],
        budgets: &ResourceBudgetManager,
        cancel: Arc<AtomicBool>,
        received: Arc<AtomicU64>,
        tracker: Arc<BlockingIoTracker>,
    ) -> Result<(), TransferError> {
        let mut source = SegmentSource::new(source);
        let result = stream_bao_checkpointed(
            &mut source,
            BaoCheckpointTarget {
                payload: &self.payload,
                proof: self.proof.as_ref(),
                directory: &self.stage_use.0.transfer_dir,
            },
            &mut self.checkpoint,
            ranges,
            budgets,
            cancel,
            received,
            tracker,
        )
        .await;
        source.check_result(result)
    }

    /// Retire the proof only after a complete file verifies independently.
    pub fn finish(
        mut self,
        budgets: &ResourceBudgetManager,
        is_cancelled: impl Fn() -> bool,
    ) -> Result<DurabilityLevel, TransferError> {
        if !verify_file(
            &mut self.payload,
            self.checkpoint.total,
            self.checkpoint.root,
            budgets,
            is_cancelled,
        )? {
            return Err(TransferError::IntegrityMismatch(
                "resumable folder file does not match its catalog".into(),
            ));
        }
        let durability = sync_file_durable_level(&self.payload)?;
        if self.proof.is_none() {
            return Ok(durability);
        }
        let dir = &self.stage_use.0.transfer_dir;
        drop(self.proof);
        unlink_if_present(dir, PROGRESS)?;
        sync_dir_handle(dir)?;
        unlink_if_present(dir, PROOF)?;
        sync_dir_handle(dir)?;
        Ok(durability)
    }
}

fn staged_parent(
    staged: &StagedFolderTransfer,
    path: &ValidatedRelPath,
    budgets: &ResourceBudgetManager,
) -> Result<Option<(Dir, OpenFilePermit)>, TransferError> {
    path.parent()
        .map(|path| {
            let path = ValidatedRelPath::parse(path, budgets.config().max_folder_depth)?;
            open_staged_subdir(&staged.tree_dir, &path, staged.tree_identity, budgets)
        })
        .transpose()
}

fn verify_file(
    file: &mut File,
    total: u64,
    root: [u8; 32],
    budgets: &ResourceBudgetManager,
    is_cancelled: impl Fn() -> bool,
) -> Result<bool, TransferError> {
    const HASH_BUFFER_BYTES: usize = 64 * 1024;
    let _worker = budgets.try_acquire_hash_worker()?;
    let _buffer = budgets.try_reserve_buffer_bytes(HASH_BUFFER_BYTES)?;
    let result = crate::durability::stream_blake3_file_checked(
        file,
        &mut vec![0; HASH_BUFFER_BYTES],
        total,
        is_cancelled,
    );
    match result {
        Ok(actual) => Ok(actual == (total, root)),
        Err(TransferError::SourceMutated(_)) => Ok(false),
        Err(error) => Err(error),
    }
}

fn validate_prefix(record: &FolderFileCheckpoint) -> Result<(), TransferError> {
    if record.prefix == 0 {
        return Ok(());
    }
    validate_file_resume_ranges(
        record.total,
        &[MissingFileRange {
            start: 0,
            end: record.prefix,
        }],
    )?;
    Ok(())
}

fn load_progress(
    dir: &Dir,
    budgets: &ResourceBudgetManager,
) -> Result<Option<FolderFileCheckpoint>, TransferError> {
    match dir.symlink_metadata(PROGRESS) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error(error)),
        Ok(_) => {}
    }
    let _permit = budgets.try_acquire_open_file()?;
    let (file, _) = open_child_file_nofollow(dir, PROGRESS, None, true)?;
    let mut bytes = Vec::new();
    file.take(MAX_PROGRESS_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    Ok(Some(decode_canonical_bounded(&bytes, MAX_PROGRESS_BYTES)?))
}

fn open_rw(
    dir: &Dir,
    name: &str,
    create: bool,
    staged: &StagedFolderTransfer,
) -> Result<Option<File>, TransferError> {
    match open_child_file_rw_nofollow(dir, name, create, Some(staged.tree_identity))? {
        OpenRwOutcome::Opened(file) => Ok(Some(file)),
        OpenRwOutcome::NotFound => Ok(None),
        OpenRwOutcome::AlreadyExists => Err(invalid_progress()),
    }
}

fn unlink_if_present(dir: &Dir, name: &str) -> Result<(), TransferError> {
    match dir.remove_file(name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(error)),
    }
}

fn invalid_progress() -> TransferError {
    TransferError::IntegrityMismatch("folder progress differs from its stage or catalog".into())
}

fn io_error(error: std::io::Error) -> TransferError {
    TransferError::Io(format!("folder resume payload: {error}"))
}
