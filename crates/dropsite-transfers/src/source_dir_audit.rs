use std::collections::HashMap;
use std::fs::File;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};

use cap_std::fs::Dir;

use crate::dir_enum::{
    BoundedChildNames, compute_children_digest, read_sorted_child_names_bounded,
};
use crate::platform::{
    StagedFileEvidence, open_child_dir_nofollow, open_child_file_nofollow, verify_dir_path_identity,
};
use crate::source_dir_pin::ScannedFolderPlan;
use crate::{FileIdentity, OpenFilePermit, ResourceBudgetManager, TransferError, ValidatedRelPath};

/// Single-entry cached parent directory handle bounded to at most 1 retained directory FD + permit
/// (`Rev 2 Plan §4.3`), dropping the prior handle before opening any replacement so hand-over-hand
/// descent peaks at 2 and settles to 1 (`P1-06`).
#[derive(Default)]
pub struct DirHandleCache {
    cached: Option<(String, Dir, OpenFilePermit)>,
}

impl DirHandleCache {
    pub fn new() -> Self {
        Self { cached: None }
    }

    pub fn clear(&mut self) {
        self.cached = None;
    }

    pub(crate) fn get_or_open<'a, F>(
        &'a mut self,
        parent_key: &str,
        opener: F,
    ) -> Result<&'a Dir, TransferError>
    where
        F: FnOnce() -> Result<(Dir, OpenFilePermit), TransferError>,
    {
        let hit = self
            .cached
            .as_ref()
            .is_some_and(|(k, _, _)| k == parent_key);
        if !hit {
            self.cached = None;
            let (dir, permit) = opener()?;
            self.cached = Some((parent_key.to_owned(), dir, permit));
        }
        Ok(&self.cached.as_ref().expect("just populated").1)
    }
}

impl ScannedFolderPlan {
    /// Open `self.files[index]` strictly handle-relatively from `pinned_root` (re-verifying every
    /// ancestor directory identity when parent changes) and verify exact scanned file metadata
    /// (`identity`, `size`, `mtime`, `btime`, `nlink == 1`) before streaming (`P1-02`, `P1-03`).
    pub fn open_verified_file(
        &self,
        index: usize,
        dir_cache: &mut DirHandleCache,
        budgets: &ResourceBudgetManager,
    ) -> Result<(File, OpenFilePermit), TransferError> {
        let entry = self
            .files
            .get(index)
            .ok_or_else(|| TransferError::IntegrityMismatch("file index out of bounds".into()))?;
        let expected = &self.file_evidence[index];
        let parent_dir = self.resolve_parent_dir(entry.path.parent(), dir_cache, budgets)?;
        let file_permit = budgets.try_acquire_open_file()?;
        let (file, actual) = open_child_file_nofollow(
            parent_dir,
            entry.path.file_name(),
            Some(self.root_evidence.identity),
            true,
        )
        .map_err(|e| TransferError::SourceMutated(format!("re-open source file failed: {e}")))?;
        verify_source_file_unchanged(expected, &actual, entry.path.as_str())?;
        Ok((file, file_permit))
    }

    /// Verify an already-open source file handle still matches its scanned metadata after streaming.
    pub fn verify_open_file_unchanged(
        &self,
        index: usize,
        file: &File,
    ) -> Result<(), TransferError> {
        let entry = self
            .files
            .get(index)
            .ok_or_else(|| TransferError::IntegrityMismatch("file index out of bounds".into()))?;
        let actual = crate::platform::file_evidence_from_handle(file)?;
        verify_source_file_unchanged(&self.file_evidence[index], &actual, entry.path.as_str())
    }

    /// Complete post-stream, pre-FIN source tree integrity audit (`P1-01`, `P1-03`, `P1-06`).
    pub fn audit_unchanged<F>(
        &self,
        budgets: &ResourceBudgetManager,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<(), TransferError>
    where
        F: FnMut(u64),
    {
        if cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        verify_dir_path_identity(&self.root_path, self.root_evidence.identity)?;
        verify_dir_membership(
            &self.pinned_root,
            self.root_children_count,
            self.root_children_digest,
            "<root>",
            budgets,
            cancel,
        )?;

        let mut audited = 0u64;
        for (dir_rel, expected_meta) in self.dirs.iter().zip(self.dir_meta.iter()) {
            if cancel.load(Ordering::Relaxed) {
                return Err(TransferError::Cancelled);
            }
            let (dir, dir_permit) = open_verified_dir_path(
                &self.pinned_root,
                dir_rel,
                self.root_evidence.identity,
                &self.dir_identity_index,
                budgets,
            )?;
            verify_dir_membership(
                &dir,
                expected_meta.children_count,
                expected_meta.children_digest,
                &dir_rel.display_escaped(),
                budgets,
                cancel,
            )?;
            drop(dir);
            drop(dir_permit);
            audited += 1;
            on_progress(audited);
        }

        let mut cache = DirHandleCache::new();
        for idx in 0..self.files.len() {
            if cancel.load(Ordering::Relaxed) {
                return Err(TransferError::Cancelled);
            }
            let (file, permit) = self.open_verified_file(idx, &mut cache, budgets)?;
            drop(file);
            drop(permit);
            audited += 1;
            on_progress(audited);
        }
        Ok(())
    }

    fn resolve_parent_dir<'a>(
        &'a self,
        parent: Option<&str>,
        dir_cache: &'a mut DirHandleCache,
        budgets: &ResourceBudgetManager,
    ) -> Result<&'a Dir, TransferError> {
        match parent {
            None => Ok(&self.pinned_root),
            Some(parent_str) => {
                let rel = ValidatedRelPath::parse(parent_str, budgets.config().max_folder_depth)?;
                dir_cache.get_or_open(parent_str, || {
                    open_verified_dir_path(
                        &self.pinned_root,
                        &rel,
                        self.root_evidence.identity,
                        &self.dir_identity_index,
                        budgets,
                    )
                })
            }
        }
    }

    /// Calculated retained heap capacities summed across stored vectors, path strings, and
    /// retained identity records (distinct from allocator-instrumented peak heap and OS RSS).
    pub fn calculated_retained_bytes(&self) -> usize {
        let dir_strs: usize = self.dirs.iter().map(|d| d.capacity_bytes()).sum();
        let file_strs: usize = self.files.iter().map(|f| f.path.capacity_bytes()).sum();
        let idx_keys: usize = self.dir_identity_index.keys().map(|k| k.capacity()).sum();
        let cap = self.dir_identity_index.capacity();
        let idx_table = if cap == 0 {
            0
        } else {
            ((cap * 8) / 7).next_power_of_two().max(4) * (size_of::<(String, FileIdentity)>() + 1)
                + 16
        };
        self.root_name.capacity_bytes()
            + dir_strs
            + file_strs
            + idx_keys
            + idx_table
            + self.dirs.capacity() * size_of::<ValidatedRelPath>()
            + self.dir_meta.capacity() * size_of::<crate::ScannedDirMeta>()
            + self.files.capacity() * size_of::<crate::ManifestFileEntry>()
            + self.file_evidence.capacity() * size_of::<StagedFileEvidence>()
    }
}

fn verify_dir_membership(
    dir: &Dir,
    expected_count: usize,
    expected_digest: [u8; 32],
    label: &str,
    budgets: &ResourceBudgetManager,
    cancel: &AtomicBool,
) -> Result<(), TransferError> {
    match read_sorted_child_names_bounded(dir, expected_count, budgets, cancel)? {
        BoundedChildNames::ExceededLimit => Err(TransferError::SourceMutated(format!(
            "directory membership grew at `{label}` during transfer"
        ))),
        BoundedChildNames::Complete { names, _permit } => {
            if names.len() != expected_count || compute_children_digest(&names) != expected_digest {
                return Err(TransferError::SourceMutated(format!(
                    "directory membership changed at `{label}` during transfer"
                )));
            }
            Ok(())
        }
    }
}

/// Descend segment-by-segment from `pinned_root` using strictly handle-relative no-follow opens,
/// accounting for the brief 2-handle hand-over-hand overlap via `budgets` (`P1-02`, `P1-06`).
pub(crate) fn open_verified_dir_path(
    pinned_root: &Dir,
    rel: &ValidatedRelPath,
    root_id: FileIdentity,
    dir_ids: &HashMap<String, FileIdentity>,
    budgets: &ResourceBudgetManager,
) -> Result<(Dir, OpenFilePermit), TransferError> {
    let mut current: Option<(Dir, OpenFilePermit)> = None;
    let mut prefix = String::with_capacity(rel.as_str().len());
    for seg in rel.segments() {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        let next_permit = budgets.try_acquire_open_file()?;
        let parent_ref = current.as_ref().map_or(pinned_root, |(d, _)| d);
        let (next_dir, ev) =
            open_child_dir_nofollow(parent_ref, seg, Some(root_id)).map_err(|e| {
                TransferError::SourceMutated(format!("ancestor dir `{prefix}` invalid: {e}"))
            })?;
        if let Some(expected_id) = dir_ids.get(&prefix)
            && ev.identity != *expected_id
        {
            return Err(TransferError::SourceMutated(format!(
                "ancestor directory `{prefix}` replaced during traversal"
            )));
        }
        current = Some((next_dir, next_permit));
    }
    current.ok_or_else(|| TransferError::InvalidFileName("empty directory relative path".into()))
}

fn verify_source_file_unchanged(
    expected: &StagedFileEvidence,
    actual: &StagedFileEvidence,
    rel: &str,
) -> Result<(), TransferError> {
    if actual.identity != expected.identity {
        return Err(TransferError::SourceMutated(format!(
            "source file `{rel}` replaced (identity changed)"
        )));
    }
    if actual.nlink != 1 {
        return Err(TransferError::SourceMutated(format!(
            "source file `{rel}` link count changed (nlink={})",
            actual.nlink
        )));
    }
    if actual.size != expected.size {
        return Err(TransferError::SourceMutated(format!(
            "source file `{rel}` size mutated ({} -> {})",
            expected.size, actual.size
        )));
    }
    if actual.mtime_nanos != expected.mtime_nanos {
        return Err(TransferError::SourceMutated(format!(
            "source file `{rel}` mtime changed"
        )));
    }
    if expected.btime_nanos.is_some() && actual.btime_nanos != expected.btime_nanos {
        return Err(TransferError::SourceMutated(format!(
            "source file `{rel}` birth time changed"
        )));
    }
    Ok(())
}
