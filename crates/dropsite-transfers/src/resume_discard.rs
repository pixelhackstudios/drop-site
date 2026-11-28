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
use crate::{ConfinedReceiveRoot, RetainedResumeClaim, TransferError};

/// Stage remnants whose eligibility record is already durably invalid.
pub struct ResidualResumeStage {
    staging_key: String,
    _storage: ResumeStoragePermit,
}

/// A discard that could not finish. Core must keep it to retry later.
pub enum DiscardFailure {
    /// The eligibility record could not be invalidated. The claim keeps its
    /// exclusive lock and reservation.
    Retained(Box<RetainedResumeClaim>, TransferError),
    /// The record is durably invalid. Remaining bytes stay charged.
    Residual(ResidualResumeStage, TransferError),
}

impl DiscardFailure {
    pub fn error(&self) -> &TransferError {
        match self {
            Self::Retained(_, error) | Self::Residual(_, error) => error,
        }
    }

    pub fn staging_key(&self) -> &str {
        match self {
            Self::Retained(claim, _) => &claim.record.staging_key,
            Self::Residual(stage, _) => &stage.staging_key,
        }
    }

    /// Whether the stage could still be offered for retry after a restart.
    pub fn record_remains(&self) -> bool {
        matches!(self, Self::Retained(..))
    }

    /// Retry the unfinished part of the discard.
    pub fn retry(self, root: &ConfinedReceiveRoot) -> Result<(), DiscardFailure> {
        match self {
            Self::Retained(claim, _) => claim.discard(root),
            Self::Residual(stage, _) => match root.cleanup_transfer_staging(&stage.staging_key) {
                Ok(()) => Ok(()),
                Err(error) => Err(Self::Residual(stage, error)),
            },
        }
    }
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
        if let Err(error) = invalidate_record(&self._transfer_dir) {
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
                _storage: _storage_permit,
            };
            DiscardFailure::Residual(stage, error)
        })
    }
}

fn invalidate_record(dir: &Dir) -> Result<(), TransferError> {
    for name in [RESUME_RECORD_NAME, RESUME_TEMP_NAME] {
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
