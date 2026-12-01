use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};

use dropsite_protocol::file_resume::{MissingFileRange, validate_file_resume_ranges};

use crate::bao_stream::stream_bao_ranges;
use crate::{
    BlockingIoTracker, DirHandleCache, DiskBackedOutboard, FreeSpaceProvider, OpenFilePermit,
    ResourceBudgetManager, SENDER_PREP_BUFFER_BYTES, SENDER_STREAM_BUFFER_BYTES, ScannedFolderPlan,
    TransferDataSink, TransferError, expected_outboard_bytes, same_filesystem,
};

/// A single source file pinned through preparation and transmission.
pub struct FolderResumeSendFile {
    file: File,
    outboard: DiskBackedOutboard,
    plan: Arc<ScannedFolderPlan>,
    index: usize,
    total: u64,
    permit: OpenFilePermit,
}

use crate::folder_resume_segment::SegmentSink;

impl FolderResumeSendFile {
    /// Open through the confined scan and require the resulting Bao root to
    /// match the root already committed by both peers. Run on a blocking worker.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        plan: Arc<ScannedFolderPlan>,
        index: usize,
        expected_root: [u8; 32],
        cache: &mut DirHandleCache,
        budgets: &ResourceBudgetManager,
        free_space: &dyn FreeSpaceProvider,
        receive_dir: Option<&Path>,
        cancel: &AtomicBool,
        hashed: &AtomicU64,
    ) -> Result<Self, TransferError> {
        let total = plan
            .files()
            .get(index)
            .ok_or_else(|| {
                TransferError::SourceMutated("folder source index out of bounds".into())
            })?
            .size;
        let (file, permit) = plan.open_verified_file(index, cache, budgets)?;
        let temp = std::env::temp_dir();
        let shared_fs = receive_dir.is_some_and(|dir| same_filesystem(&temp, dir));
        let space = budgets.try_reserve_outboard_with_space_and_inodes(
            expected_outboard_bytes(total),
            free_space.available_bytes(&temp)?,
            free_space.available_inodes(&temp),
            shared_fs,
        )?;
        let outboard = DiskBackedOutboard::build_from_open_file(
            &file,
            total,
            cancel,
            hashed,
            Some(space),
            budgets.try_acquire_open_file()?,
            budgets.try_acquire_open_file()?,
            budgets.try_reserve_buffer_bytes(SENDER_PREP_BUFFER_BYTES)?,
            budgets.try_acquire_hash_worker()?,
        )?;
        plan.verify_open_file_unchanged(index, &file)?;
        if outboard.root() != expected_root {
            return Err(TransferError::SourceMutated(
                "folder source differs from the committed content catalog".into(),
            ));
        }
        Ok(Self {
            file,
            outboard,
            plan,
            index,
            total,
            permit,
        })
    }

    /// Write the selected authenticated groups to one segment of the folder data stream.
    pub async fn send<S: TransferDataSink>(
        self,
        ranges: &[MissingFileRange],
        sink: &mut S,
        budgets: &ResourceBudgetManager,
        cancel: Arc<AtomicBool>,
        bytes_sent: Arc<AtomicU64>,
        tracker: Arc<BlockingIoTracker>,
    ) -> Result<(), TransferError> {
        validate_file_resume_ranges(self.total, ranges)?;
        self.plan
            .verify_open_file_unchanged(self.index, &self.file)?;
        let buf_permit = budgets.try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES)?;
        let clone_permit = budgets.try_acquire_open_file()?;
        let clone = self
            .file
            .try_clone()
            .map_err(|error| TransferError::Io(format!("clone folder resume source: {error}")))?;
        let mut sink = SegmentSink(sink);
        stream_bao_ranges(
            clone,
            self.total,
            self.outboard,
            ranges,
            &mut sink,
            cancel,
            bytes_sent,
            clone_permit,
            buf_permit,
            tracker,
        )
        .await?;
        self.plan
            .verify_open_file_unchanged(self.index, &self.file)?;
        drop(self.file);
        drop(self.permit);
        sink.end().await
    }
}
