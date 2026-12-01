//! Confined sender-side records for authenticated retry.

use std::fs::File;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use cap_std::fs::Dir;
use dropsite_identity::{DeviceId, TrustGeneration};
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId};
use dropsite_protocol::folder_resume::{FolderResumeCommitment, FolderResumeId};
use serde::{Deserialize, Serialize};

use crate::platform::{
    open_child_dir_nofollow, open_receive_root_dir, verify_staging_dir_security,
};
use crate::resume_sender_records::{self as records, SenderRecord};
use crate::resume_store_fs::{lock_resume_store, open_resume_store_at};
use crate::{FileIdentity, TransferError, ValidatedFileName};

const RESUME_DIR_NAME: &str = ".dropsite-resume";
const FOLDER_RESUME_DIR_NAME: &str = ".dropsite-folder-resume";
const RESUME_LOCK_NAME: &str = ".resume.lock";
const MAX_SOURCE_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderResumeRecord {
    pub commitment: FileResumeCommitment,
    pub receiver_trust_generation: TrustGeneration,
    pub source_path: PathBuf,
    pub accepted_at_unix: u64,
}

impl SenderRecord for SenderResumeRecord {
    fn id(&self) -> [u8; 16] {
        self.commitment.id.0
    }

    fn receiver(&self) -> DeviceId {
        self.commitment.receiver
    }

    fn validate(&self) -> Result<(), TransferError> {
        ValidatedFileName::parse(&self.commitment.file_name)?;
        validate_source_path(&self.source_path)
    }
}

/// The catalog is regenerated from the confined source on retry and must
/// reproduce this committed root and persistent identity digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderFolderResumeRecord {
    pub commitment: FolderResumeCommitment,
    pub receiver_trust_generation: TrustGeneration,
    pub source_path: PathBuf,
    #[serde(with = "serde_bytes")]
    pub source_identity_digest: [u8; 32],
    pub accepted_at_unix: u64,
}

impl SenderRecord for SenderFolderResumeRecord {
    fn id(&self) -> [u8; 16] {
        self.commitment.id.0
    }

    fn receiver(&self) -> DeviceId {
        self.commitment.receiver
    }

    fn validate(&self) -> Result<(), TransferError> {
        self.commitment.validate_bounds()?;
        ValidatedFileName::parse(&self.commitment.offer.root_name)?;
        validate_source_path(&self.source_path)
    }
}

fn validate_source_path(path: &Path) -> Result<(), TransferError> {
    if !path.is_absolute() || path.as_os_str().len() > MAX_SOURCE_PATH_BYTES {
        return Err(TransferError::Io("invalid resume source path".into()));
    }
    Ok(())
}

/// The original sender lock serializes both record kinds. The sibling
/// directory prevents previous binaries from treating folder records as debris.
pub struct SenderResumeStore {
    dir: Dir,
    profile: Dir,
    profile_identity: FileIdentity,
}

impl SenderResumeStore {
    pub fn open(profile: &Path) -> Result<Self, TransferError> {
        let (profile, evidence) = open_receive_root_dir(profile)?;
        Ok(Self {
            dir: open_resume_store_at(&profile, evidence.identity, RESUME_DIR_NAME)?,
            profile,
            profile_identity: evidence.identity,
        })
    }

    fn lock(&self) -> Result<File, TransferError> {
        lock_resume_store(&self.dir, RESUME_LOCK_NAME)
    }

    fn folder_dir(&self) -> Result<Option<Dir>, TransferError> {
        match self.profile.symlink_metadata(FOLDER_RESUME_DIR_NAME) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(TransferError::Io(format!(
                    "inspect sender folder store: {error}"
                )));
            }
        }
        let (dir, _) = open_child_dir_nofollow(
            &self.profile,
            FOLDER_RESUME_DIR_NAME,
            Some(self.profile_identity),
        )?;
        verify_staging_dir_security(&dir)?;
        Ok(Some(dir))
    }

    pub fn retain(
        &self,
        keep: impl FnMut(&SenderResumeRecord) -> bool,
    ) -> Result<Vec<SenderResumeRecord>, TransferError> {
        let _lock = self.lock()?;
        records::reconcile(&self.dir, Some(RESUME_LOCK_NAME), keep)
    }

    pub fn retain_folders(
        &self,
        keep: impl FnMut(&SenderFolderResumeRecord) -> bool,
    ) -> Result<Vec<SenderFolderResumeRecord>, TransferError> {
        let _lock = self.lock()?;
        match self.folder_dir()? {
            Some(dir) => records::reconcile(&dir, None, keep),
            None => Ok(Vec::new()),
        }
    }

    fn create_record(&self, record: &impl SenderRecord, folder: bool) -> Result<(), TransferError> {
        record.validate()?;
        let _lock = self.lock()?;
        let id = record.id();
        let folder_dir = self.folder_dir()?;
        if records::contains(&self.dir, id)? {
            return Err(TransferError::DuplicateResumeId);
        }
        if let Some(dir) = &folder_dir
            && records::contains(dir, id)?
        {
            return Err(TransferError::DuplicateResumeId);
        }
        let files: Vec<SenderResumeRecord> =
            records::reconcile(&self.dir, Some(RESUME_LOCK_NAME), |_| true)?;
        let folders: Vec<SenderFolderResumeRecord> = match &folder_dir {
            Some(dir) => records::reconcile(dir, None, |_| true)?,
            None => Vec::new(),
        };
        if files.len() + folders.len() >= crate::MAX_RESUME_RECORDS_PER_PROFILE {
            return Err(TransferError::ResumeCapacityExhausted(
                "sender resume profile limit reached".into(),
            ));
        }
        let peer = record.receiver();
        let for_peer = files
            .iter()
            .map(SenderRecord::receiver)
            .chain(folders.iter().map(SenderRecord::receiver))
            .filter(|receiver| *receiver == peer)
            .count();
        if for_peer >= crate::MAX_RESUME_RECORDS_PER_PEER {
            return Err(TransferError::ResumeCapacityExhausted(
                "sender resume peer limit reached".into(),
            ));
        }
        if folder {
            let dir = match folder_dir {
                Some(dir) => dir,
                None => open_resume_store_at(
                    &self.profile,
                    self.profile_identity,
                    FOLDER_RESUME_DIR_NAME,
                )?,
            };
            records::create(&dir, record)
        } else {
            records::create(&self.dir, record)
        }
    }

    pub fn create(&self, record: &SenderResumeRecord) -> Result<(), TransferError> {
        self.create_record(record, false)
    }

    pub fn create_folder(&self, record: &SenderFolderResumeRecord) -> Result<(), TransferError> {
        self.create_record(record, true)
    }

    pub fn read(&self, id: FileResumeId) -> Result<Option<SenderResumeRecord>, TransferError> {
        let _lock = self.lock()?;
        records::read(&self.dir, id.0)
    }

    pub fn read_folder(
        &self,
        id: FolderResumeId,
    ) -> Result<Option<SenderFolderResumeRecord>, TransferError> {
        let _lock = self.lock()?;
        match self.folder_dir()? {
            Some(dir) => records::read(&dir, id.0),
            None => Ok(None),
        }
    }

    /// Durably remove a record. Removing an absent record succeeds.
    pub fn remove(&self, id: FileResumeId) -> Result<(), TransferError> {
        let _lock = self.lock()?;
        records::remove(&self.dir, id.0)
    }

    pub fn remove_folder(&self, id: FolderResumeId) -> Result<(), TransferError> {
        let _lock = self.lock()?;
        if let Some(dir) = self.folder_dir()? {
            records::remove(&dir, id.0)?;
        }
        Ok(())
    }
}
