use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use dropsite_protocol::FolderTreeRootHasher;
use dropsite_protocol::folder_resume::FOLDER_RESUME_ROOT_BYTES;

use crate::durability::stream_blake3_file_checked;
use crate::platform::{DurabilityLevel, sync_file_durable_level};
use crate::{
    DirHandleCache, FreeSpaceProvider, OpenFilePermit, OutboardSpacePermit, ResourceBudgetManager,
    ScannedFolderPlan, TransferError, folder_source_identity_digest, same_filesystem,
};

const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// An ordered sequence of fixed-width roots in a confined file. The surrounding
/// store accounts for disk space and supplies an already-accounted file handle.
pub struct FolderResumeCatalog {
    file: File,
    offset: u64,
    count: u64,
    tree_root: [u8; 32],
    _open_file: OpenFilePermit,
    _sender_space: Option<OutboardSpacePermit>,
}

pub struct FolderResumeCatalogWriter {
    file: File,
    offset: u64,
    count: u64,
    written: u64,
    tree: FolderTreeRootHasher,
    open_file: OpenFilePermit,
}

fn io_error(error: std::io::Error) -> TransferError {
    TransferError::Io(format!("folder resume catalog I/O: {error}"))
}

fn catalog_len(count: u64, budgets: &ResourceBudgetManager) -> Result<u64, TransferError> {
    if count > budgets.config().max_folder_entries {
        return Err(TransferError::BudgetExceeded(
            "folder resume catalog entries".into(),
        ));
    }
    count
        .checked_mul(FOLDER_RESUME_ROOT_BYTES as u64)
        .ok_or_else(|| {
            TransferError::BudgetExceeded("folder resume catalog length overflow".into())
        })
}

impl FolderResumeCatalogWriter {
    /// The caller supplies a newly created, empty file at offset zero.
    pub fn new(
        file: File,
        open_file: OpenFilePermit,
        count: u64,
        manifest_hash: [u8; 32],
        budgets: &ResourceBudgetManager,
    ) -> Result<Self, TransferError> {
        Self::after_prefix(file, open_file, count, manifest_hash, budgets, 0)
    }

    pub(crate) fn after_prefix(
        mut file: File,
        open_file: OpenFilePermit,
        count: u64,
        manifest_hash: [u8; 32],
        budgets: &ResourceBudgetManager,
        offset: u64,
    ) -> Result<Self, TransferError> {
        catalog_len(count, budgets)?
            .checked_add(offset)
            .ok_or_else(|| {
                TransferError::BudgetExceeded("folder resume catalog end overflow".into())
            })?;
        if file.metadata().map_err(io_error)?.len() != offset {
            return Err(TransferError::IntegrityMismatch(
                "invalid catalog output offset".into(),
            ));
        }
        file.seek(SeekFrom::Start(offset)).map_err(io_error)?;
        Ok(Self {
            file,
            offset,
            count,
            written: 0,
            tree: FolderTreeRootHasher::new(&manifest_hash),
            open_file,
        })
    }

    pub fn append(&mut self, first_index: u64, bytes: &[u8]) -> Result<(), TransferError> {
        let roots = bytes.as_chunks::<FOLDER_RESUME_ROOT_BYTES>();
        let count = roots.0.len() as u64;
        if first_index != self.written
            || count == 0
            || !roots.1.is_empty()
            || count > self.count - self.written
        {
            return Err(TransferError::IntegrityMismatch(
                "invalid catalog chunk geometry".into(),
            ));
        }
        self.file.write_all(bytes).map_err(io_error)?;
        for root in roots.0 {
            self.tree.push_file_root(root);
        }
        self.written += count;
        Ok(())
    }

    /// The owning store must also persist the catalog's parent entry before committing.
    pub fn finish(self, expected: Option<[u8; 32]>) -> Result<FolderResumeCatalog, TransferError> {
        self.finish_with_durability(expected)
            .map(|(catalog, _)| catalog)
    }

    pub(crate) fn finish_with_durability(
        self,
        expected: Option<[u8; 32]>,
    ) -> Result<(FolderResumeCatalog, DurabilityLevel), TransferError> {
        let tree_root = self.tree.finalize();
        if self.written != self.count || expected.is_some_and(|root| root != tree_root) {
            return Err(TransferError::IntegrityMismatch(
                "folder catalog commitment mismatch".into(),
            ));
        }
        let durability = sync_file_durable_level(&self.file)?;
        Ok((
            FolderResumeCatalog {
                file: self.file,
                offset: self.offset,
                count: self.count,
                tree_root,
                _open_file: self.open_file,
                _sender_space: None,
            },
            durability,
        ))
    }

    pub fn prepare_source(
        mut self,
        plan: &ScannedFolderPlan,
        budgets: &ResourceBudgetManager,
        cancel: &AtomicBool,
    ) -> Result<FolderResumeCatalog, TransferError> {
        let _worker = budgets.try_acquire_hash_worker()?;
        let _buffer = budgets.try_reserve_buffer_bytes(HASH_BUFFER_BYTES)?;
        let mut scratch = vec![0; HASH_BUFFER_BYTES];
        let mut dirs = DirHandleCache::new();
        for (index, entry) in plan.files().iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err(TransferError::Cancelled);
            }
            let (mut file, _permit) = plan.open_verified_file(index, &mut dirs, budgets)?;
            let (size, root) =
                stream_blake3_file_checked(&mut file, &mut scratch, entry.size, || {
                    cancel.load(Ordering::Relaxed)
                })?;
            if size != entry.size {
                return Err(TransferError::SourceMutated(
                    "file shrank during catalog preparation".into(),
                ));
            }
            plan.verify_open_file_unchanged(index, &file)?;
            self.append(index as u64, &root)?;
        }
        dirs.clear();
        plan.audit_unchanged(budgets, cancel, |_| {})?;
        self.finish(None)
    }
}

impl FolderResumeCatalog {
    /// Build the bounded scratch catalog before persisting a sender commitment.
    /// The source identity and content must both match when regenerating it.
    pub fn prepare_sender(
        plan: &ScannedFolderPlan,
        budgets: &ResourceBudgetManager,
        free_space: &dyn FreeSpaceProvider,
        receive_dir: Option<&Path>,
        cancel: &AtomicBool,
    ) -> Result<(Self, [u8; 32]), TransferError> {
        let source_identity = folder_source_identity_digest(plan, budgets, cancel)?;
        let catalog = Self::prepare_sender_with_identity(
            plan,
            source_identity,
            budgets,
            free_space,
            receive_dir,
            cancel,
        )?;
        Ok((catalog, source_identity))
    }

    pub(crate) fn prepare_sender_with_identity(
        plan: &ScannedFolderPlan,
        source_identity: [u8; 32],
        budgets: &ResourceBudgetManager,
        free_space: &dyn FreeSpaceProvider,
        receive_dir: Option<&Path>,
        cancel: &AtomicBool,
    ) -> Result<Self, TransferError> {
        let count = plan.files().len() as u64;
        let temp = std::env::temp_dir();
        let space = budgets.try_reserve_outboard_with_space_and_inodes(
            catalog_len(count, budgets)?,
            free_space.available_bytes(&temp)?,
            free_space.available_inodes(&temp),
            receive_dir.is_some_and(|dir| same_filesystem(&temp, dir)),
        )?;
        let permit = budgets.try_acquire_open_file()?;
        let file = tempfile::tempfile_in(&temp).map_err(io_error)?;
        let mut catalog =
            FolderResumeCatalogWriter::new(file, permit, count, plan.manifest_hash(), budgets)?
                .prepare_source(plan, budgets, cancel)?;
        if source_identity != folder_source_identity_digest(plan, budgets, cancel)? {
            return Err(TransferError::SourceMutated(
                "folder source identity changed during content commitment".into(),
            ));
        }
        catalog._sender_space = Some(space);
        Ok(catalog)
    }

    pub fn reopen(
        file: File,
        open_file: OpenFilePermit,
        count: u64,
        manifest_hash: [u8; 32],
        tree_root: [u8; 32],
        budgets: &ResourceBudgetManager,
        cancel: &AtomicBool,
    ) -> Result<Self, TransferError> {
        Self::reopen_after_prefix(
            file,
            open_file,
            count,
            manifest_hash,
            tree_root,
            budgets,
            cancel,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reopen_after_prefix(
        mut file: File,
        open_file: OpenFilePermit,
        count: u64,
        manifest_hash: [u8; 32],
        tree_root: [u8; 32],
        budgets: &ResourceBudgetManager,
        cancel: &AtomicBool,
        offset: u64,
    ) -> Result<Self, TransferError> {
        let expected_len = catalog_len(count, budgets)?
            .checked_add(offset)
            .ok_or_else(|| {
                TransferError::BudgetExceeded("folder resume catalog end overflow".into())
            })?;
        if file.metadata().map_err(io_error)?.len() != expected_len {
            return Err(TransferError::IntegrityMismatch(
                "invalid persisted catalog length".into(),
            ));
        }
        file.seek(SeekFrom::Start(offset)).map_err(io_error)?;
        let mut tree = FolderTreeRootHasher::new(&manifest_hash);
        let mut roots = [[0; FOLDER_RESUME_ROOT_BYTES]; 128];
        let mut remaining = count;
        while remaining != 0 {
            if cancel.load(Ordering::Relaxed) {
                return Err(TransferError::Cancelled);
            }
            let count = remaining.min(roots.len() as u64) as usize;
            let batch = &mut roots[..count];
            file.read_exact(batch.as_flattened_mut())
                .map_err(io_error)?;
            for root in batch {
                tree.push_file_root(root);
            }
            remaining -= count as u64;
        }
        if tree.finalize() != tree_root {
            return Err(TransferError::IntegrityMismatch(
                "persisted catalog commitment mismatch".into(),
            ));
        }
        Ok(Self {
            file,
            offset,
            count,
            tree_root,
            _open_file: open_file,
            _sender_space: None,
        })
    }

    pub(crate) fn sync_file(&self) -> Result<DurabilityLevel, TransferError> {
        sync_file_durable_level(&self.file)
    }

    pub fn tree_root(&self) -> [u8; 32] {
        self.tree_root
    }

    pub fn read_roots(
        &mut self,
        first_index: u64,
        roots: &mut [[u8; FOLDER_RESUME_ROOT_BYTES]],
    ) -> Result<(), TransferError> {
        if first_index > self.count || roots.len() as u64 > self.count - first_index {
            return Err(TransferError::IntegrityMismatch(
                "catalog read out of bounds".into(),
            ));
        }
        self.file
            .seek(SeekFrom::Start(
                self.offset + first_index * FOLDER_RESUME_ROOT_BYTES as u64,
            ))
            .map_err(io_error)?;
        self.file
            .read_exact(roots.as_flattened_mut())
            .map_err(io_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_ordered_bounded_and_validated_on_reopen() {
        let budgets = ResourceBudgetManager::new(Default::default());
        let manifest_hash = [7; 32];
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog");
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let mut writer = FolderResumeCatalogWriter::new(
            file,
            budgets.try_acquire_open_file().unwrap(),
            2,
            manifest_hash,
            &budgets,
        )
        .unwrap();
        assert!(writer.append(1, &[1; 32]).is_err());
        assert!(writer.append(0, &[1; 31]).is_err());
        assert!(writer.append(0, &[1; 96]).is_err());
        writer.append(0, &[1; 32]).unwrap();
        writer.append(1, &[2; 32]).unwrap();
        let mut catalog = writer.finish(None).unwrap();
        let expected = catalog.tree_root();
        let mut roots = [[0; 32]; 2];
        catalog.read_roots(0, &mut roots).unwrap();
        assert_eq!(roots, [[1; 32], [2; 32]]);
        assert!(catalog.read_roots(1, &mut roots).is_err());
        drop(catalog);
        let cancel = AtomicBool::new(false);
        let open = || {
            FolderResumeCatalog::reopen(
                File::open(&path).unwrap(),
                budgets.try_acquire_open_file().unwrap(),
                2,
                manifest_hash,
                expected,
                &budgets,
                &cancel,
            )
        };
        assert!(open().is_ok());
        std::fs::write(&path, [47; 64]).unwrap();
        assert!(open().is_err());
        std::fs::write(&path, [47; 63]).unwrap();
        assert!(open().is_err());
    }

    #[test]
    fn source_catalog_hashes_empty_and_nonempty_files_in_manifest_order() {
        let budgets = ResourceBudgetManager::new(Default::default());
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("b"), b"payload").unwrap();
        std::fs::write(source.join("a"), b"").unwrap();
        let cancel = AtomicBool::new(false);
        let plan = ScannedFolderPlan::scan(&source, budgets.clone(), &cancel).unwrap();
        let mut catalog = FolderResumeCatalogWriter::new(
            tempfile::tempfile().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            2,
            plan.manifest_hash(),
            &budgets,
        )
        .unwrap()
        .prepare_source(&plan, &budgets, &cancel)
        .unwrap();
        let mut roots = [[0; 32]; 2];
        catalog.read_roots(0, &mut roots).unwrap();
        assert_eq!(
            roots,
            [
                *blake3::hash(b"").as_bytes(),
                *blake3::hash(b"payload").as_bytes()
            ]
        );

        if std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_some() {
            let (mut prepared, identity) = FolderResumeCatalog::prepare_sender(
                &plan,
                &budgets,
                &crate::OsFreeSpaceProvider,
                None,
                &cancel,
            )
            .unwrap();
            assert_eq!(
                identity,
                folder_source_identity_digest(&plan, &budgets, &cancel).unwrap()
            );
            assert_eq!(prepared.tree_root(), catalog.tree_root());
            let mut prepared_roots = [[0; 32]; 2];
            prepared.read_roots(0, &mut prepared_roots).unwrap();
            assert_eq!(prepared_roots, roots);
            assert_eq!(budgets.snapshot().reserved_outboard_bytes, 64);
            assert_eq!(budgets.snapshot().reserved_outboard_inodes, 1);
            drop(prepared);
            assert_eq!(budgets.snapshot().reserved_outboard_bytes, 0);
            assert_eq!(budgets.snapshot().reserved_outboard_inodes, 0);
        }
    }
}
