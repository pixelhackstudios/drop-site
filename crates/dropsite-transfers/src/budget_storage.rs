use crate::TransferError;
use crate::budget::ResourceBudgetManager;
use crate::budget_config::{OUTBOARD_TEMP_INODES, SINGLE_FILE_STAGING_OVERHEAD_INODES};
use crate::budget_permits::{OutboardSpacePermit, RetainedStagingPermit, StagingSpacePermit};

impl ResourceBudgetManager {
    /// Reconstruct quota ownership for blocks and inodes already present on disk.
    /// The caller must hold the stage's exclusive liveness lock and verify its record.
    pub fn try_restore_staging_reservation(
        &self,
        bytes: u64,
        inodes: u64,
    ) -> Result<RetainedStagingPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let next_bytes = c.staging_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("restored staging byte overflow".into())
        })?;
        let next_inodes = c.staging_inodes.checked_add(inodes).ok_or_else(|| {
            TransferError::BudgetExceeded("restored staging inode overflow".into())
        })?;
        if self.inner.cfg.max_staging_bytes > 0 && next_bytes > self.inner.cfg.max_staging_bytes {
            return Err(TransferError::BudgetExceeded(
                "retained staging exceeds max_staging_bytes".into(),
            ));
        }
        c.staging_bytes = next_bytes;
        c.staging_inodes = next_inodes;
        c.retained_staging_bytes += bytes;
        c.retained_staging_inodes += inodes;
        Ok(RetainedStagingPermit {
            inner: Some(self.inner.clone()),
            bytes,
            inodes,
        })
    }

    pub fn try_reserve_staging_bytes(
        &self,
        bytes: u64,
    ) -> Result<StagingSpacePermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let next = c.staging_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("staging byte reservation overflow".into())
        })?;
        if self.inner.cfg.max_staging_bytes > 0 && next > self.inner.cfg.max_staging_bytes {
            return Err(TransferError::BudgetExceeded(
                "max_staging_bytes limit reached".into(),
            ));
        }
        let next_inodes = c
            .staging_inodes
            .checked_add(SINGLE_FILE_STAGING_OVERHEAD_INODES)
            .ok_or_else(|| {
                TransferError::BudgetExceeded("staging inode reservation overflow".into())
            })?;
        c.staging_bytes = next;
        c.staging_inodes = next_inodes;
        Ok(StagingSpacePermit {
            inner: self.inner.clone(),
            bytes,
            inodes: SINGLE_FILE_STAGING_OVERHEAD_INODES,
        })
    }

    pub fn try_reserve_staging_with_space(
        &self,
        bytes: u64,
        available_bytes: u64,
        share_fs_with_outboard: bool,
    ) -> Result<StagingSpacePermit, TransferError> {
        self.try_reserve_staging_and_inodes(
            bytes,
            SINGLE_FILE_STAGING_OVERHEAD_INODES,
            available_bytes,
            None,
            share_fs_with_outboard,
        )
    }

    /// Atomically enforce BOTH free-space floor AND free-inode floor across concurrent transfers
    /// (including shared-FS sender outboards) under one lock (`INV-PERF-03`, `P1-03`).
    /// The returned `StagingSpacePermit` retains BOTH byte and inode reservations until dropped.
    pub fn try_reserve_staging_and_inodes(
        &self,
        bytes: u64,
        inodes: u64,
        available_bytes: u64,
        available_inodes: Option<u64>,
        share_fs_with_outboard: bool,
    ) -> Result<StagingSpacePermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let existing_bytes = if share_fs_with_outboard {
            c.staging_bytes
                .saturating_sub(c.retained_staging_bytes)
                .saturating_add(c.outboard_bytes)
        } else {
            c.staging_bytes.saturating_sub(c.retained_staging_bytes)
        };
        crate::check_space_budget(
            available_bytes,
            bytes,
            existing_bytes,
            self.inner.cfg.min_free_space_bytes,
        )?;
        if let Some(avail_inodes) = available_inodes {
            let existing_inodes = if share_fs_with_outboard {
                c.staging_inodes
                    .saturating_sub(c.retained_staging_inodes)
                    .saturating_add(c.outboard_inodes)
            } else {
                c.staging_inodes.saturating_sub(c.retained_staging_inodes)
            };
            crate::check_inode_budget(
                avail_inodes,
                inodes,
                existing_inodes,
                self.inner.cfg.min_free_inodes,
            )?;
        }
        let next_bytes = c.staging_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("staging byte reservation overflow".into())
        })?;
        if self.inner.cfg.max_staging_bytes > 0 && next_bytes > self.inner.cfg.max_staging_bytes {
            return Err(TransferError::BudgetExceeded(
                "max_staging_bytes limit reached".into(),
            ));
        }
        let next_inodes = c.staging_inodes.checked_add(inodes).ok_or_else(|| {
            TransferError::BudgetExceeded("staging inode reservation overflow".into())
        })?;
        c.staging_bytes = next_bytes;
        c.staging_inodes = next_inodes;
        Ok(StagingSpacePermit {
            inner: self.inner.clone(),
            bytes,
            inodes,
        })
    }

    pub fn try_reserve_outboard_bytes(
        &self,
        bytes: u64,
    ) -> Result<OutboardSpacePermit, TransferError> {
        self.reserve_outboard_inner(bytes, None, None, false)
    }

    pub fn try_reserve_outboard_with_space(
        &self,
        bytes: u64,
        available_bytes: u64,
        share_fs_with_staging: bool,
    ) -> Result<OutboardSpacePermit, TransferError> {
        self.reserve_outboard_inner(bytes, Some(available_bytes), None, share_fs_with_staging)
    }

    /// Atomically enforce BOTH free-space floor AND free-inode floor for a sender outboard temp
    /// file under one lock (`INV-PERF-03`, `P1-03`).
    pub fn try_reserve_outboard_with_space_and_inodes(
        &self,
        bytes: u64,
        available_bytes: u64,
        available_inodes: Option<u64>,
        share_fs_with_staging: bool,
    ) -> Result<OutboardSpacePermit, TransferError> {
        self.reserve_outboard_inner(
            bytes,
            Some(available_bytes),
            available_inodes,
            share_fs_with_staging,
        )
    }

    fn reserve_outboard_inner(
        &self,
        bytes: u64,
        available_bytes: Option<u64>,
        available_inodes: Option<u64>,
        share_fs_with_staging: bool,
    ) -> Result<OutboardSpacePermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if let Some(avail) = available_bytes {
            let existing = if share_fs_with_staging {
                c.outboard_bytes
                    .saturating_add(c.staging_bytes.saturating_sub(c.retained_staging_bytes))
            } else {
                c.outboard_bytes
            };
            crate::check_space_budget(avail, bytes, existing, self.inner.cfg.min_free_space_bytes)?;
        }
        if let Some(avail_inodes) = available_inodes {
            let existing_inodes = if share_fs_with_staging {
                c.outboard_inodes
                    .saturating_add(c.staging_inodes.saturating_sub(c.retained_staging_inodes))
            } else {
                c.outboard_inodes
            };
            crate::check_inode_budget(
                avail_inodes,
                OUTBOARD_TEMP_INODES,
                existing_inodes,
                self.inner.cfg.min_free_inodes,
            )?;
        }
        let next = c.outboard_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("outboard byte reservation overflow".into())
        })?;
        if self.inner.cfg.max_outboard_bytes > 0 && next > self.inner.cfg.max_outboard_bytes {
            return Err(TransferError::BudgetExceeded(
                "max_outboard_bytes limit reached".into(),
            ));
        }
        let next_inodes = c
            .outboard_inodes
            .checked_add(OUTBOARD_TEMP_INODES)
            .ok_or_else(|| {
                TransferError::BudgetExceeded("outboard inode reservation overflow".into())
            })?;
        c.outboard_bytes = next;
        c.outboard_inodes = next_inodes;
        Ok(OutboardSpacePermit {
            inner: self.inner.clone(),
            bytes,
            inodes: OUTBOARD_TEMP_INODES,
        })
    }
}
