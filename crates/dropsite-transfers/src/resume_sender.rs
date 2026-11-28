//! Confined sender-side source records for authenticated single-file retry.

use std::fs::File;
use std::io::ErrorKind;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use cap_std::fs::Dir;
use dropsite_identity::TrustGeneration;
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId};
use dropsite_protocol::{decode_canonical_bounded, encode_cde_bounded};
use serde::{Deserialize, Serialize};

use crate::confinement::create_dir_restricted_raw;
use crate::platform::{
    OpenRwOutcome, open_child_dir_nofollow, open_child_file_create_new_nofollow,
    open_child_file_nofollow, open_child_file_rw_nofollow, open_receive_root_dir, sync_dir_handle,
    sync_file_durable_level, verify_staging_dir_security,
};
use crate::{TransferError, ValidatedFileName};

const RESUME_DIR_NAME: &str = ".dropsite-resume";
const RESUME_LOCK_NAME: &str = ".resume.lock";
const RECORD_SUFFIX: &str = ".cbor";
const TEMP_SUFFIX: &str = ".cbor.tmp";
const MAX_RECORD_BYTES: usize = 8192;
const MAX_SOURCE_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderResumeRecord {
    pub commitment: FileResumeCommitment,
    pub receiver_trust_generation: TrustGeneration,
    pub source_path: PathBuf,
    pub accepted_at_unix: u64,
}

impl SenderResumeRecord {
    fn validate(&self) -> Result<(), TransferError> {
        ValidatedFileName::parse(&self.commitment.file_name)?;
        if !self.source_path.is_absolute()
            || self.source_path.as_os_str().len() > MAX_SOURCE_PATH_BYTES
        {
            return Err(TransferError::Io("invalid resume source path".into()));
        }
        Ok(())
    }
}

/// A stable lock serializes multiple CLI processes sharing the same profile.
pub struct SenderResumeStore {
    dir: Dir,
}

impl SenderResumeStore {
    pub fn open(profile: &Path) -> Result<Self, TransferError> {
        let (root, evidence) = open_receive_root_dir(profile)?;
        match create_dir_restricted_raw(&root, RESUME_DIR_NAME) {
            Ok(()) => {
                let _ = sync_dir_handle(&root)?;
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(TransferError::Io(format!(
                    "create sender resume directory failed: {err}"
                )));
            }
        }
        let (dir, _) = open_child_dir_nofollow(&root, RESUME_DIR_NAME, Some(evidence.identity))?;
        verify_staging_dir_security(&dir)?;
        Ok(Self { dir })
    }

    fn lock(&self) -> Result<File, TransferError> {
        for _ in 0..16 {
            match open_child_file_rw_nofollow(&self.dir, RESUME_LOCK_NAME, false, None)? {
                OpenRwOutcome::Opened(file) => {
                    file.lock().map_err(|e| {
                        TransferError::Io(format!("lock sender resume store failed: {e}"))
                    })?;
                    return Ok(file);
                }
                OpenRwOutcome::NotFound => {}
                OpenRwOutcome::AlreadyExists => unreachable!("existing-open cannot create"),
            }
            match open_child_file_rw_nofollow(&self.dir, RESUME_LOCK_NAME, true, None)? {
                OpenRwOutcome::Opened(file) => {
                    file.lock().map_err(|e| {
                        TransferError::Io(format!("lock sender resume store failed: {e}"))
                    })?;
                    return Ok(file);
                }
                OpenRwOutcome::NotFound | OpenRwOutcome::AlreadyExists => std::thread::yield_now(),
            }
        }
        Err(TransferError::Io(
            "sender resume lock creation race limit exceeded".into(),
        ))
    }

    fn record_name(id: FileResumeId) -> String {
        let mut name =
            id.0.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
        name.push_str(RECORD_SUFFIX);
        name
    }

    /// Under the stable profile lock, delete interrupted temporary records and
    /// undecodable entries, then remove valid records `keep` rejects. Returns
    /// the records that remain. A record that cannot be read is ineligible:
    /// retry requires a complete, validated record.
    fn reconcile_locked(
        &self,
        mut keep: impl FnMut(&SenderResumeRecord) -> bool,
    ) -> Result<Vec<SenderResumeRecord>, TransferError> {
        let entries = self
            .dir
            .entries()
            .map_err(|e| TransferError::Io(format!("list sender resume records failed: {e}")))?;
        let mut names = Vec::new();
        for entry in entries {
            let name = entry
                .map_err(|e| TransferError::Io(format!("inspect sender resume entry failed: {e}")))?
                .file_name();
            if name != RESUME_LOCK_NAME {
                names.push(name);
            }
        }
        let mut kept = Vec::new();
        let mut removed = false;
        for name in names {
            let record = name
                .to_str()
                .filter(|name| name.ends_with(RECORD_SUFFIX) && !name.ends_with(TEMP_SUFFIX))
                .and_then(|name| self.read_named(name).ok());
            match record {
                Some(record) if keep(&record) => kept.push(record),
                _ => {
                    self.remove_entry(&name)?;
                    removed = true;
                }
            }
        }
        if removed {
            let _ = sync_dir_handle(&self.dir)?;
        }
        Ok(kept)
    }

    fn remove_entry(&self, name: &std::ffi::OsStr) -> Result<(), TransferError> {
        match self.dir.remove_file(name) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(TransferError::Io(format!(
                "remove sender resume entry failed: {err}"
            ))),
        }
    }

    /// Reconcile the store and return every remaining eligible record.
    pub fn retain(
        &self,
        keep: impl FnMut(&SenderResumeRecord) -> bool,
    ) -> Result<Vec<SenderResumeRecord>, TransferError> {
        let _lock = self.lock()?;
        self.reconcile_locked(keep)
    }

    // Called under the stable profile lock so admission and creation are one
    // operation across independently opened stores.
    fn check_capacity(&self, peer: dropsite_identity::DeviceId) -> Result<(), TransferError> {
        let records = self.reconcile_locked(|_| true)?;
        if records.len() >= crate::MAX_RESUME_RECORDS_PER_PROFILE {
            return Err(TransferError::ResumeCapacityExhausted(
                "sender resume profile limit reached".into(),
            ));
        }
        let for_peer = records
            .iter()
            .filter(|record| record.commitment.receiver == peer)
            .count();
        if for_peer >= crate::MAX_RESUME_RECORDS_PER_PEER {
            return Err(TransferError::ResumeCapacityExhausted(
                "sender resume peer limit reached".into(),
            ));
        }
        Ok(())
    }

    pub fn create(&self, record: &SenderResumeRecord) -> Result<(), TransferError> {
        record.validate()?;
        let encoded = encode_cde_bounded(record, MAX_RECORD_BYTES)?;
        let _lock = self.lock()?;
        let name = Self::record_name(record.commitment.id);
        match self.dir.symlink_metadata(&name) {
            Ok(_) => return Err(TransferError::DuplicateResumeId),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(TransferError::Io(format!(
                    "inspect sender resume ID failed: {err}"
                )));
            }
        }
        self.check_capacity(record.commitment.receiver)?;
        // Write a complete record under a temporary name, then publish it by
        // rename. The final name never holds a partial record.
        let temp = format!("{name}.tmp");
        let (mut file, _) = open_child_file_create_new_nofollow(&self.dir, &temp, None)?;
        let written = file
            .write_all(&encoded)
            .map_err(|e| TransferError::Io(format!("write sender resume record failed: {e}")))
            .and_then(|()| sync_file_durable_level(&file).map(|_| ()));
        drop(file);
        if let Err(error) = written {
            let _ = self.dir.remove_file(&temp);
            return Err(error);
        }
        self.dir
            .rename(&temp, &self.dir, &name)
            .map_err(|e| TransferError::Io(format!("publish sender resume record failed: {e}")))?;
        let _ = sync_dir_handle(&self.dir)?;
        Ok(())
    }

    pub fn read(&self, id: FileResumeId) -> Result<Option<SenderResumeRecord>, TransferError> {
        let _lock = self.lock()?;
        let name = Self::record_name(id);
        match self.dir.symlink_metadata(&name) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(TransferError::Io(format!(
                    "inspect sender resume record failed: {err}"
                )));
            }
        }
        self.read_named(&name).map(Some)
    }

    fn read_named(&self, name: &str) -> Result<SenderResumeRecord, TransferError> {
        let (file, evidence) = open_child_file_nofollow(&self.dir, name, None, true)?;
        if evidence.size > MAX_RECORD_BYTES as u64 {
            return Err(TransferError::Io("sender resume record too large".into()));
        }
        let mut bytes = Vec::with_capacity(evidence.size as usize);
        file.take(MAX_RECORD_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| TransferError::Io(format!("read sender resume record failed: {e}")))?;
        let record: SenderResumeRecord = decode_canonical_bounded(&bytes, MAX_RECORD_BYTES)?;
        record.validate()?;
        if Self::record_name(record.commitment.id) != name {
            return Err(TransferError::Io("sender resume ID mismatch".into()));
        }
        Ok(record)
    }

    /// Durably remove a record. Removing an absent record succeeds.
    pub fn remove(&self, id: FileResumeId) -> Result<(), TransferError> {
        let _lock = self.lock()?;
        self.remove_entry(std::ffi::OsStr::new(&Self::record_name(id)))?;
        let _ = sync_dir_handle(&self.dir)?;
        Ok(())
    }
}
