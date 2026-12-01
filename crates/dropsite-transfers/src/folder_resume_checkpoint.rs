use std::fs::TryLockError;
use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use dropsite_identity::{DeviceId, TrustGeneration};
use dropsite_protocol::folder_resume::{
    FOLDER_RESUME_VERSION, FolderResumeCatalogChunk, FolderResumeCommitment,
};
use dropsite_protocol::{decode_canonical_bounded, encode_cde_bounded};
use serde::{Deserialize, Serialize};

use crate::confinement::STAGING_LOCK_NAME;
use crate::durability::FINALIZE_RECORD_NAME;
use crate::folder_confinement::{
    STAGED_FOLDER_TREE_NAME, STAGED_MANIFEST_NAME, STAGED_MANIFEST_TMP_NAME,
};
use crate::folder_recovery_manifest::{read_canonical_section, write_canonical_section};
use crate::platform::{
    DurabilityLevel, OpenChildDirOutcome, OpenRwOutcome, combine_durability,
    open_child_dir_nofollow, open_child_dir_nofollow_classified,
    open_child_file_create_new_nofollow, open_child_file_nofollow, open_child_file_rw_nofollow,
    sync_dir_handle, sync_file_durable_level, verify_staging_dir_security,
};
use crate::resume_ownership::{
    FOLDER_RESUME_RECORD_NAME, FOLDER_RESUME_TEMP_NAME, folder_resume_stage_owner,
};
use crate::{
    BudgetedFolderManifest, ConfinedReceiveRoot, FolderResumeCatalog, FolderResumeCatalogWriter,
    ResourceBudgetManager, StagedFolderTransfer, TransferError, ValidatedFolderOffer,
};

const MAX_RECORD_BYTES: usize = 4096;

/// Immutable receiver acceptance. The on-disk marker is published only after
/// the canonical manifest and content catalog are durable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderResumeReceiverRecord {
    version: u16,
    pub staging_key: String,
    pub commitment: FolderResumeCommitment,
    pub peer_trust_generation: TrustGeneration,
    pub accepted_at_unix: u64,
}

impl FolderResumeReceiverRecord {
    fn validate(
        &self,
        staged: &StagedFolderTransfer,
        budgets: &ResourceBudgetManager,
    ) -> Result<ValidatedFolderOffer, TransferError> {
        if self.version != FOLDER_RESUME_VERSION
            || self.staging_key != staged.staging_key
            || folder_resume_stage_owner(&self.staging_key) != Some(self.commitment.receiver)
        {
            return Err(TransferError::IntegrityMismatch(
                "folder resume receiver record does not match its stage".into(),
            ));
        }
        self.commitment.validate_bounds()?;
        ValidatedFolderOffer::validate(&[0; 32], &self.commitment.offer, budgets.config())
    }
}

/// Holds the staging owner's borrow while the incoming catalog is written.
pub struct FolderResumeReceiverPreparation<'a> {
    staged: &'a StagedFolderTransfer,
    manifest: &'a BudgetedFolderManifest,
    record: FolderResumeReceiverRecord,
    writer: FolderResumeCatalogWriter,
    budgets: &'a ResourceBudgetManager,
}

impl<'a> FolderResumeReceiverPreparation<'a> {
    pub fn begin(
        staged: &'a StagedFolderTransfer,
        manifest: &'a BudgetedFolderManifest,
        commitment: FolderResumeCommitment,
        peer_trust_generation: TrustGeneration,
        accepted_at_unix: u64,
        budgets: &'a ResourceBudgetManager,
    ) -> Result<Self, TransferError> {
        let record = FolderResumeReceiverRecord {
            version: FOLDER_RESUME_VERSION,
            staging_key: staged.staging_key.clone(),
            commitment,
            peer_trust_generation,
            accepted_at_unix,
        };
        let offer = record.validate(staged, budgets)?;
        if manifest.manifest_hash() != offer.manifest_hash
            || manifest.manifest_bytes() != offer.manifest_bytes
            || manifest.root_name() != &offer.root_name
            || manifest.files().len() as u64 != offer.file_count
            || manifest.dirs().len() as u64 != offer.dir_count
            || manifest.total_bytes() != offer.total_bytes
        {
            return Err(TransferError::IntegrityMismatch(
                "folder resume catalog does not match the accepted manifest".into(),
            ));
        }
        if has_entry(&staged.transfer_dir, FOLDER_RESUME_RECORD_NAME)?
            || has_entry(&staged.transfer_dir, FINALIZE_RECORD_NAME)?
        {
            return Err(TransferError::IntegrityMismatch(
                "folder resume receiver already committed or finalizing".into(),
            ));
        }
        let permit = budgets.try_acquire_open_file()?;
        let (mut file, _) = open_child_file_create_new_nofollow(
            &staged.transfer_dir,
            STAGED_MANIFEST_TMP_NAME,
            Some(staged.tree_identity),
        )?;
        write_canonical_section(&mut file, manifest, budgets)?;
        let writer = FolderResumeCatalogWriter::after_prefix(
            file,
            permit,
            offer.file_count,
            offer.manifest_hash,
            budgets,
            offer.manifest_bytes,
        )?;
        Ok(Self {
            staged,
            manifest,
            record,
            writer,
            budgets,
        })
    }

    pub fn append(&mut self, chunk: &FolderResumeCatalogChunk) -> Result<(), TransferError> {
        chunk.validate_bounds()?;
        if chunk.id != self.record.commitment.id {
            return Err(TransferError::IntegrityMismatch(
                "folder resume catalog belongs to another transfer".into(),
            ));
        }
        self.writer.append(chunk.first_index, &chunk.roots)
    }

    /// Commit, then reopen the persisted catalog for the live payload path.
    pub fn commit_for_payload(
        self,
        cancel: &AtomicBool,
    ) -> Result<
        (
            FolderResumeReceiverRecord,
            FolderResumeCatalog,
            DurabilityLevel,
        ),
        TransferError,
    > {
        let staged = self.staged;
        let budgets = self.budgets;
        let record = self.record.clone();
        let offer = record.validate(staged, budgets)?;
        let durability = self.commit(cancel)?;
        let permit = budgets.try_acquire_open_file()?;
        let (file, _) = open_child_file_nofollow(
            &staged.transfer_dir,
            STAGED_MANIFEST_NAME,
            Some(staged.tree_identity),
            true,
        )?;
        let catalog = reopen_catalog(file, permit, &record, &offer, budgets, cancel)?;
        Ok((record, catalog, durability))
    }

    /// A successful return permits acknowledgment of this commitment. The
    /// caller still owns trust, admission, and cancellation policy.
    pub fn commit(self, cancel: &AtomicBool) -> Result<DurabilityLevel, TransferError> {
        let dir = &self.staged.transfer_dir;
        let data = encode_cde_bounded(&self.record, MAX_RECORD_BYTES)?;
        let tree_durability =
            self.staged
                .sync_manifest_dirs(self.manifest, self.budgets, cancel, |_| {})?;
        let (catalog, catalog_durability) = self
            .writer
            .finish_with_durability(Some(self.record.commitment.tree_root))?;
        drop(catalog);
        if cancel.load(Ordering::SeqCst) {
            return Err(TransferError::Cancelled);
        }
        dir.rename(STAGED_MANIFEST_TMP_NAME, dir, STAGED_MANIFEST_NAME)
            .map_err(io_error)?;
        let _permit = self.budgets.try_acquire_open_file()?;
        let manifest_durability = sync_dir_handle(dir)?;
        let (mut marker, _) = open_child_file_create_new_nofollow(
            dir,
            FOLDER_RESUME_TEMP_NAME,
            Some(self.staged.tree_identity),
        )?;
        marker.write_all(&data).map_err(io_error)?;
        let record_durability = sync_file_durable_level(&marker)?;
        drop(marker);
        dir.rename(FOLDER_RESUME_TEMP_NAME, dir, FOLDER_RESUME_RECORD_NAME)
            .map_err(io_error)?;
        let stage_durability = sync_dir_handle(dir)?;
        Ok(combine_durability(
            combine_durability(tree_durability, catalog_durability),
            combine_durability(
                manifest_durability,
                combine_durability(record_durability, stage_durability),
            ),
        ))
    }
}

impl ConfinedReceiveRoot {
    /// Reclaim a retained stage with its original kernel lock. Journal-driven
    /// finalization is checked while owning that lock.
    pub fn claim_folder_resume_stage(
        &self,
        key: &str,
        receiver: DeviceId,
        budgets: &ResourceBudgetManager,
    ) -> Result<Option<StagedFolderTransfer>, TransferError> {
        if folder_resume_stage_owner(key) != Some(receiver) {
            return Ok(None);
        }
        let _coord_permit = budgets.try_acquire_open_file()?;
        let _coord_lock = self.acquire_coord_lock()?;
        let staging_identity = self.staging_identity();
        let transfer_dir_permit = budgets.try_acquire_open_file()?;
        let transfer_dir = match open_child_dir_nofollow_classified(
            self.staging_dir(),
            key,
            Some(staging_identity),
        )? {
            OpenChildDirOutcome::Opened(dir, _) => dir,
            OpenChildDirOutcome::NotFound => return Ok(None),
            OpenChildDirOutcome::NotDirectoryOrLink(_) => {
                return Err(TransferError::IntegrityMismatch(
                    "folder resume stage is not a confined directory".into(),
                ));
            }
        };
        verify_staging_dir_security(&transfer_dir)?;
        let lock_permit = budgets.try_acquire_open_file()?;
        let lock_file = match open_child_file_rw_nofollow(
            &transfer_dir,
            STAGING_LOCK_NAME,
            false,
            Some(staging_identity),
        )? {
            OpenRwOutcome::Opened(file) => file,
            OpenRwOutcome::NotFound => return Ok(None),
            OpenRwOutcome::AlreadyExists => unreachable!("existing-only file open"),
        };
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(error)) => return Err(io_error(error)),
        }
        if has_entry(&transfer_dir, FINALIZE_RECORD_NAME)?
            || !has_entry(&transfer_dir, FOLDER_RESUME_RECORD_NAME)?
        {
            return Ok(None);
        }
        let tree_permit = budgets.try_acquire_open_file()?;
        let (tree_dir, evidence) = open_child_dir_nofollow(
            &transfer_dir,
            STAGED_FOLDER_TREE_NAME,
            Some(staging_identity),
        )?;
        verify_staging_dir_security(&tree_dir)?;
        Ok(Some(StagedFolderTransfer {
            staging_key: key.to_owned(),
            transfer_dir,
            tree_dir,
            tree_identity: evidence.identity,
            lock_file,
            resume_payload_active: AtomicBool::new(false),
            _transfer_dir_permit: transfer_dir_permit,
            _tree_dir_permit: tree_permit,
            _lock_permit: lock_permit,
        }))
    }
}

fn has_entry(dir: &cap_std::fs::Dir, name: &str) -> Result<bool, TransferError> {
    match dir.symlink_metadata(name) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(error)),
    }
}

pub fn load_folder_resume_receiver(
    staged: &StagedFolderTransfer,
    budgets: &ResourceBudgetManager,
    cancel: &AtomicBool,
) -> Result<
    (
        FolderResumeReceiverRecord,
        BudgetedFolderManifest,
        FolderResumeCatalog,
    ),
    TransferError,
> {
    let record: FolderResumeReceiverRecord = {
        let _permit = budgets.try_acquire_open_file()?;
        let (file, evidence) = open_child_file_nofollow(
            &staged.transfer_dir,
            FOLDER_RESUME_RECORD_NAME,
            Some(staged.tree_identity),
            true,
        )?;
        if evidence.size > MAX_RECORD_BYTES as u64 {
            return Err(TransferError::IntegrityMismatch(
                "folder resume receiver record exceeds byte bound".into(),
            ));
        }
        let mut data = Vec::with_capacity(evidence.size as usize);
        file.take(MAX_RECORD_BYTES as u64 + 1)
            .read_to_end(&mut data)
            .map_err(io_error)?;
        decode_canonical_bounded(&data, MAX_RECORD_BYTES)?
    };
    let offer = record.validate(staged, budgets)?;
    let permit = budgets.try_acquire_open_file()?;
    let (mut file, _) = open_child_file_nofollow(
        &staged.transfer_dir,
        STAGED_MANIFEST_NAME,
        Some(staged.tree_identity),
        true,
    )?;
    let manifest = read_canonical_section(&mut file, offer.clone(), budgets)?;
    let catalog = reopen_catalog(file, permit, &record, &offer, budgets, cancel)?;
    Ok((record, manifest, catalog))
}

fn reopen_catalog(
    file: std::fs::File,
    permit: crate::OpenFilePermit,
    record: &FolderResumeReceiverRecord,
    offer: &ValidatedFolderOffer,
    budgets: &ResourceBudgetManager,
    cancel: &AtomicBool,
) -> Result<FolderResumeCatalog, TransferError> {
    FolderResumeCatalog::reopen_after_prefix(
        file,
        permit,
        offer.file_count,
        offer.manifest_hash,
        record.commitment.tree_root,
        budgets,
        cancel,
        offer.manifest_bytes,
    )
}

fn io_error(error: std::io::Error) -> TransferError {
    TransferError::Io(format!("folder resume receiver state: {error}"))
}
