//! Discard of retained single-file resume stages.
//!
//! The eligibility record is removed and its directory synchronized before
//! any payload or proof bytes are deleted. An interruption after that point
//! leaves an ordinary abandoned stage that recovery deletes, never a resumable
//! one. Bytes that remain after a failed cleanup stay charged to the original
//! storage reservation until a retry removes them.

use std::fmt;
use std::io::ErrorKind;

use cap_std::fs::Dir;

use crate::platform::sync_dir_handle;
use crate::resume_checkpoint::{RESUME_RECORD_NAME, RESUME_TEMP_NAME, ResumeStoragePermit};
use crate::resume_ownership::FOLDER_RESUME_TEMP_NAME;
use crate::{
    ConfinedReceiveRoot, FOLDER_RESUME_RECORD_NAME, FolderResumeReceiverRecord,
    ResourceBudgetManager, RetainedResumeClaim, StagedFolderTransfer, StagingSpacePermit,
    TransferError, recover_staging_for_receiver,
};

pub struct RetainedFolderResumeClaim {
    pub record: FolderResumeReceiverRecord,
    pub staged: StagedFolderTransfer,
    pub storage: Vec<StagingSpacePermit>,
}

enum ResidualStorage {
    File { _permit: ResumeStoragePermit },
    Folder { _permits: Vec<StagingSpacePermit> },
}

/// Stage remnants whose eligibility record is already durably invalid.
pub struct ResidualResumeStage {
    staging_key: String,
    _storage: ResidualStorage,
}

/// A discard that could not finish. Core must keep it to retry later.
pub enum DiscardFailure {
    /// The eligibility record could not be invalidated. The claim keeps its
    /// exclusive lock and reservation.
    Retained(Box<RetainedResumeClaim>, TransferError),
    RetainedFolder(Box<RetainedFolderResumeClaim>, TransferError),
    /// The record is durably invalid. Remaining bytes stay charged.
    Residual(ResidualResumeStage, TransferError),
    /// A finalizer may have crossed the rename boundary. Only journal-aware recovery may clean it.
    FolderFinalization(
        Box<ResidualResumeStage>,
        dropsite_identity::DeviceId,
        ResourceBudgetManager,
        TransferError,
    ),
}

impl DiscardFailure {
    pub fn error(&self) -> &TransferError {
        match self {
            Self::Retained(_, error)
            | Self::RetainedFolder(_, error)
            | Self::Residual(_, error)
            | Self::FolderFinalization(_, _, _, error) => error,
        }
    }

    pub fn staging_key(&self) -> &str {
        match self {
            Self::Retained(claim, _) => &claim.record.staging_key,
            Self::RetainedFolder(claim, _) => &claim.record.staging_key,
            Self::Residual(stage, _) => &stage.staging_key,
            Self::FolderFinalization(stage, ..) => &stage.staging_key,
        }
    }

    /// Whether the stage could still be offered for retry after a restart.
    pub fn record_remains(&self) -> bool {
        matches!(self, Self::Retained(..) | Self::RetainedFolder(..))
    }

    /// Keep a folder's allocation until its stage is durably absent. A journal may
    /// refer to a published destination, so generic discard is unsafe here.
    pub fn recover_folder_finalization(
        root: &ConfinedReceiveRoot,
        staging_key: String,
        storage: Vec<StagingSpacePermit>,
        receiver: dropsite_identity::DeviceId,
        budgets: ResourceBudgetManager,
    ) -> Result<(), Self> {
        let stage = ResidualResumeStage {
            staging_key,
            _storage: ResidualStorage::Folder { _permits: storage },
        };
        finish_folder_recovery(root, stage, receiver, budgets)
    }

    /// Retry the unfinished part of the discard.
    pub fn retry(self, root: &ConfinedReceiveRoot) -> Result<(), DiscardFailure> {
        match self {
            Self::Retained(claim, _) => claim.discard(root),
            Self::RetainedFolder(claim, _) => claim.discard(root),
            Self::FolderFinalization(stage, receiver, budgets, _) => {
                finish_folder_recovery(root, *stage, receiver, budgets)
            }
            Self::Residual(stage, _) => {
                let cleanup = match &stage._storage {
                    ResidualStorage::File { .. } => {
                        root.cleanup_transfer_staging(&stage.staging_key)
                    }
                    ResidualStorage::Folder { .. } => {
                        root.cleanup_unlocked_folder_resume_staging(&stage.staging_key)
                    }
                };
                cleanup.map_err(|error| Self::Residual(stage, error))
            }
        }
    }
}

fn finish_folder_recovery(
    root: &ConfinedReceiveRoot,
    stage: ResidualResumeStage,
    receiver: dropsite_identity::DeviceId,
    budgets: ResourceBudgetManager,
) -> Result<(), DiscardFailure> {
    if root.sync_if_staging_absent(&stage.staging_key).is_ok() {
        return Ok(());
    }
    let result = recover_staging_for_receiver(root, &stage.staging_key, &budgets, receiver)
        .and_then(|_| root.sync_if_staging_absent(&stage.staging_key));
    result.map_err(|error| {
        DiscardFailure::FolderFinalization(Box::new(stage), receiver, budgets, error)
    })
}

impl fmt::Debug for DiscardFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = if self.record_remains() {
            "Retained"
        } else {
            "Residual"
        };
        f.debug_struct("DiscardFailure")
            .field("kind", &kind)
            .field("error", self.error())
            .finish()
    }
}

impl fmt::Display for DiscardFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error().fmt(f)
    }
}

impl RetainedResumeClaim {
    /// Delete an ineligible, expired, or discarded stage while its exclusive
    /// lock is held. Core must surface and keep any failure.
    pub fn discard(self, root: &ConfinedReceiveRoot) -> Result<(), DiscardFailure> {
        if let Err(error) =
            invalidate_record(&self._transfer_dir, [RESUME_RECORD_NAME, RESUME_TEMP_NAME])
        {
            return Err(DiscardFailure::Retained(Box::new(self), error));
        }
        let Self {
            record,
            _transfer_dir: transfer_dir,
            _lock_file: lock_file,
            _dir_permit,
            _lock_permit,
            _storage_permit,
        } = self;
        let result = root.cleanup_owned_staging(&record.staging_key, transfer_dir, lock_file);
        drop((_dir_permit, _lock_permit));
        result.map_err(|error| {
            let stage = ResidualResumeStage {
                staging_key: record.staging_key,
                _storage: ResidualStorage::File {
                    _permit: _storage_permit,
                },
            };
            DiscardFailure::Residual(stage, error)
        })
    }
}

impl RetainedFolderResumeClaim {
    pub fn discard(self, root: &ConfinedReceiveRoot) -> Result<(), DiscardFailure> {
        if let Err(error) = invalidate_record(
            &self.staged.transfer_dir,
            [FOLDER_RESUME_RECORD_NAME, FOLDER_RESUME_TEMP_NAME],
        ) {
            return Err(DiscardFailure::RetainedFolder(Box::new(self), error));
        }
        let Self {
            record,
            staged,
            storage,
        } = self;
        staged.cleanup(root).map_err(|error| {
            let stage = ResidualResumeStage {
                staging_key: record.staging_key,
                _storage: ResidualStorage::Folder { _permits: storage },
            };
            DiscardFailure::Residual(stage, error)
        })
    }
}

fn invalidate_record(dir: &Dir, names: [&str; 2]) -> Result<(), TransferError> {
    for name in names {
        match dir.remove_file(name) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(TransferError::Io(format!(
                    "invalidate resume record failed: {error}"
                )));
            }
        }
    }
    sync_dir_handle(dir)?;
    Ok(())
}
