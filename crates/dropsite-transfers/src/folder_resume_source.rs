use std::path::Path;
use std::sync::atomic::AtomicBool;

use crate::{
    FolderResumeCatalog, FreeSpaceProvider, ResourceBudgetManager, ScannedFolderPlan,
    SenderFolderResumeRecord, TransferError,
};

impl ScannedFolderPlan {
    /// Resolve the durable source path while the accepted root is still pinned.
    pub fn persistent_resume_path(
        &self,
        budgets: &ResourceBudgetManager,
    ) -> Result<std::path::PathBuf, TransferError> {
        let path = std::fs::canonicalize(self.root_path())
            .map_err(|_| TransferError::SourceMutated("folder source path unavailable".into()))?;
        if path.file_name().and_then(|name| name.to_str()) != Some(self.root_name().as_str()) {
            return Err(TransferError::SourceMutated(
                "resolved folder source has another root name".into(),
            ));
        }
        let _permit = budgets.try_acquire_open_file()?;
        crate::platform::verify_dir_path_identity(&path, self.root_evidence().identity)?;
        Ok(path)
    }
}

impl SenderFolderResumeRecord {
    /// Reopen a retained source before any retry may use its bytes. The scan
    /// and catalog must reproduce the accepted manifest, object identities,
    /// and exact content. Run on a blocking worker.
    pub fn reopen_source(
        &self,
        budgets: &ResourceBudgetManager,
        free_space: &dyn FreeSpaceProvider,
        receive_dir: Option<&Path>,
        cancel: &AtomicBool,
    ) -> Result<(ScannedFolderPlan, FolderResumeCatalog), TransferError> {
        let plan = ScannedFolderPlan::scan(&self.source_path, budgets.clone(), cancel)?;
        let offer = &self.commitment.offer;
        if plan.root_name().as_str() != offer.root_name
            || plan.manifest_hash() != offer.manifest_hash
            || plan.manifest_bytes() != offer.manifest_bytes
            || plan.total_bytes() != offer.total_bytes
            || plan.files().len() as u64 != offer.file_count
            || plan.dirs().len() as u64 != offer.dir_count
        {
            return Err(TransferError::SourceMutated(
                "folder source differs from the accepted manifest".into(),
            ));
        }
        let current_identity = folder_source_identity_digest(&plan, budgets, cancel)?;
        if current_identity != self.source_identity_digest {
            return Err(TransferError::SourceMutated(
                "folder source no longer has the accepted object identities".into(),
            ));
        }
        let catalog = FolderResumeCatalog::prepare_sender_with_identity(
            &plan,
            current_identity,
            budgets,
            free_space,
            receive_dir,
            cancel,
        )?;
        if catalog.tree_root() != self.commitment.tree_root {
            return Err(TransferError::SourceMutated(
                "folder source differs from the accepted file contents".into(),
            ));
        }
        Ok((plan, catalog))
    }
}

/// Bind the ordered manifest to persistent identities obtained from confined,
/// no-follow handles. An unsupported source remains eligible for ordinary
/// folder transfer without retaining a resume record.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn folder_source_identity_digest(
    plan: &ScannedFolderPlan,
    budgets: &ResourceBudgetManager,
    cancel: &AtomicBool,
) -> Result<[u8; 32], TransferError> {
    use std::sync::atomic::Ordering;

    use crate::platform::{dir_evidence_from_handle, verify_dir_path_identity};
    use crate::source_dir_audit::open_verified_dir_path;

    let mut hash = blake3::Hasher::new_derive_key("dropsite-v1-folder-resume-source-evidence");
    let volume = source_volume(&plan.pinned_root).map_err(|_| unsupported_identity())?;
    hash.update(&volume);
    hash.update(&plan.manifest_hash());
    hash.update(&(plan.dirs().len() as u64).to_le_bytes());
    hash.update(&(plan.files().len() as u64).to_le_bytes());
    verify_dir_path_identity(plan.root_path(), plan.root_evidence().identity)?;
    let root = dir_evidence_from_handle(&plan.pinned_root)?;
    hash_source_object(&mut hash, &plan.pinned_root, &root, root.identity, &volume)?;
    for (path, expected) in plan.dirs().iter().zip(plan.dir_meta()) {
        if cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        let (dir, _permit) = open_verified_dir_path(
            &plan.pinned_root,
            path,
            plan.root_evidence().identity,
            &plan.dir_identity_index,
            budgets,
        )?;
        let evidence = dir_evidence_from_handle(&dir)?;
        if evidence.identity != expected.evidence.identity {
            return Err(TransferError::SourceMutated(
                "source directory changed during identity capture".into(),
            ));
        }
        hash_source_object(&mut hash, &dir, &evidence, root.identity, &volume)?;
    }
    let mut cache = crate::DirHandleCache::new();
    for (index, evidence) in plan.file_evidence().iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        let (file, _permit) = plan.open_verified_file(index, &mut cache, budgets)?;
        hash_source_object(&mut hash, &file, evidence, root.identity, &volume)?;
    }
    cache.clear();
    plan.audit_unchanged(budgets, cancel, |_| {})?;
    Ok(*hash.finalize().as_bytes())
}

#[cfg(target_os = "linux")]
use crate::platform::linux_source_identity::filesystem_identity as source_volume;
#[cfg(target_os = "macos")]
use crate::platform::macos_source_identity::filesystem_identity as source_volume;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn hash_source_object(
    hash: &mut blake3::Hasher,
    fd: &impl std::os::fd::AsFd,
    evidence: &crate::StagedFileEvidence,
    root: crate::FileIdentity,
    _volume: &[u8; 16],
) -> Result<(), TransferError> {
    if let (
        crate::FileIdentity::Unix { dev: root_dev, .. },
        crate::FileIdentity::Unix { dev, ino: _ino },
    ) = (root, evidence.identity)
        && dev == root_dev
    {
        #[cfg(target_os = "linux")]
        let identity = crate::platform::linux_source_identity::object_identity(fd)
            .map_err(|_| unsupported_identity())?;
        #[cfg(target_os = "macos")]
        let identity = {
            let _ = fd;
            _ino.to_le_bytes()
        };
        hash.update(&identity);
        return hash_evidence(hash, evidence);
    }
    Err(unsupported_identity())
}

#[cfg(windows)]
fn source_volume(fd: &impl std::os::windows::io::AsRawHandle) -> std::io::Result<[u8; 8]> {
    crate::platform::windows_source_identity::filesystem_identity(fd).map(u64::to_le_bytes)
}

#[cfg(windows)]
fn hash_source_object(
    hash: &mut blake3::Hasher,
    fd: &impl std::os::windows::io::AsRawHandle,
    evidence: &crate::StagedFileEvidence,
    _root: crate::FileIdentity,
    volume: &[u8; 8],
) -> Result<(), TransferError> {
    let identity =
        crate::platform::windows_source_identity::object_identity(fd, u64::from_le_bytes(*volume))
            .map_err(|_| unsupported_identity())?;
    hash.update(&identity);
    hash_evidence(hash, evidence)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn hash_evidence(
    hash: &mut blake3::Hasher,
    evidence: &crate::StagedFileEvidence,
) -> Result<(), TransferError> {
    let (Some(birth), Some(modified)) = (evidence.btime_nanos, evidence.mtime_nanos) else {
        return Err(unsupported_identity());
    };
    hash.update(&birth.to_le_bytes());
    hash.update(&modified.to_le_bytes());
    hash.update(&evidence.nlink.to_le_bytes());
    hash.update(&evidence.size.to_le_bytes());
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn folder_source_identity_digest(
    _plan: &ScannedFolderPlan,
    _budgets: &ResourceBudgetManager,
    _cancel: &AtomicBool,
) -> Result<[u8; 32], TransferError> {
    Err(unsupported_identity())
}

fn unsupported_identity() -> TransferError {
    TransferError::UnsupportedPlatform("persistent folder source identity unavailable".into())
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos", windows)))]
mod tests {
    use super::*;
    use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
    use dropsite_protocol::folder_resume::{FolderResumeCommitment, FolderResumeId};
    use dropsite_protocol::{BAO_CHUNK_GROUP_LOG, FolderOffer, PROTOCOL_VERSION_V2, TransferId};
    #[cfg(not(windows))]
    use std::fs::File;
    use std::fs::FileTimes;

    use crate::{OsFreeSpaceProvider, SenderResumeStore};

    #[test]
    fn persistent_source_reopen_rejects_tree_changes_and_byte_identical_replacement() {
        let budgets = ResourceBudgetManager::new(Default::default());
        let cancel = AtomicBool::new(false);
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        std::fs::create_dir(&source).unwrap();
        let path = source.join("file");
        std::fs::write(&path, b"identical").unwrap();
        let before = ScannedFolderPlan::scan(&source, budgets.clone(), &cancel).unwrap();
        let digest = match folder_source_identity_digest(&before, &budgets, &cancel) {
            Ok(digest) => digest,
            Err(TransferError::UnsupportedPlatform(reason))
                if reason == "persistent folder source identity unavailable"
                    && std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_none() =>
            {
                return;
            }
            Err(error) => panic!("{error}"),
        };
        let free_space = OsFreeSpaceProvider;
        let (catalog, committed_digest) =
            FolderResumeCatalog::prepare_sender(&before, &budgets, &free_space, None, &cancel)
                .unwrap();
        assert_eq!(committed_digest, digest);
        let sender = LocalIdentity::generate("sender").unwrap();
        let receiver = LocalIdentity::generate("receiver").unwrap();
        let trust = FileTrustStore::open(dir.path().join("trust.cbor")).unwrap();
        trust
            .trust_device(TrustedDeviceRecord {
                device_id: receiver.device_id(),
                user_id: receiver.user_id(),
                device_label: "receiver".into(),
                trusted_at_unix: 1,
            })
            .unwrap();
        let id = FolderResumeId([5; 16]);
        let record = SenderFolderResumeRecord {
            commitment: FolderResumeCommitment {
                id,
                sender: sender.device_id(),
                receiver: receiver.device_id(),
                offer: FolderOffer {
                    version: PROTOCOL_VERSION_V2,
                    transfer_id: TransferId([6; 16]),
                    root_name: before.root_name().as_str().into(),
                    total_bytes: before.total_bytes(),
                    file_count: before.files().len() as u64,
                    dir_count: before.dirs().len() as u64,
                    manifest_bytes: before.manifest_bytes(),
                    manifest_hash: before.manifest_hash(),
                    chunk_group_log: BAO_CHUNK_GROUP_LOG,
                },
                tree_root: catalog.tree_root(),
            },
            receiver_trust_generation: trust
                .trust_generation(&receiver.device_id())
                .unwrap()
                .unwrap(),
            source_path: before.persistent_resume_path(&budgets).unwrap(),
            source_identity_digest: digest,
            accepted_at_unix: 1,
        };
        SenderResumeStore::open(dir.path())
            .unwrap()
            .create_folder(&record)
            .unwrap();
        drop((before, catalog, record));
        let retained = SenderResumeStore::open(dir.path())
            .unwrap()
            .read_folder(id)
            .unwrap()
            .unwrap();
        let (reopened, catalog) = retained
            .reopen_source(&budgets, &free_space, None, &cancel)
            .unwrap();
        let original_manifest = reopened.manifest_hash();
        assert_eq!(catalog.tree_root(), retained.commitment.tree_root);
        drop((reopened, catalog));
        let dir_mtime = std::fs::metadata(&source).unwrap().modified().unwrap();
        let file_mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let restore_time = |path: &Path, mtime| {
            #[cfg(windows)]
            let file = {
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::{
                    FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES,
                };

                std::fs::OpenOptions::new()
                    .access_mode(FILE_WRITE_ATTRIBUTES)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(path)
                    .unwrap()
            };
            #[cfg(not(windows))]
            let file = File::open(path).unwrap();
            file.set_times(FileTimes::new().set_modified(mtime))
                .unwrap();
            assert_eq!(std::fs::metadata(path).unwrap().modified().unwrap(), mtime);
        };
        let expect_manifest_change = || {
            assert!(matches!(
                retained.reopen_source(&budgets, &free_space, None, &cancel),
                Err(TransferError::SourceMutated(reason)) if reason.contains("accepted manifest")
            ));
        };
        let additional = source.join("additional");
        std::fs::write(&additional, b"").unwrap();
        expect_manifest_change();
        std::fs::remove_file(additional).unwrap();
        let original = dir.path().join("original");
        std::fs::rename(&path, &original).unwrap();
        expect_manifest_change();
        std::fs::rename(&original, &path).unwrap();

        std::fs::write(&path, b"different").unwrap();
        restore_time(&path, file_mtime);
        restore_time(&source, dir_mtime);
        assert!(matches!(
            retained.reopen_source(&budgets, &free_space, None, &cancel),
            Err(TransferError::SourceMutated(reason)) if reason.contains("accepted file contents")
        ));

        std::fs::rename(&path, original).unwrap();
        std::fs::write(&path, b"identical").unwrap();
        restore_time(&path, file_mtime);
        restore_time(&source, dir_mtime);
        let replacement = ScannedFolderPlan::scan(&source, budgets.clone(), &cancel).unwrap();
        assert_eq!(replacement.manifest_hash(), original_manifest);
        assert!(matches!(
            retained.reopen_source(&budgets, &free_space, None, &cancel),
            Err(TransferError::SourceMutated(reason))
                if reason.contains("object identities")
        ));
    }
}
