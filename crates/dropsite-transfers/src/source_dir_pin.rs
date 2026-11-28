use std::collections::{HashMap, HashSet};
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use cap_std::fs::Dir;

use crate::dir_enum::{
    BoundedChildNames, compute_children_digest, read_sorted_child_names_bounded,
};
use crate::folder_manifest::{
    ManifestFileEntry, compute_manifest_digest, normalized_collision_path,
};
use crate::folder_manifest_accounting::{
    FIXED_DECODE_SCRATCH_BYTES, grow_permit_to, hashmap_insert_budget, hashset_insert_budget,
    hashset_table_budget, plan_vec_growth, vec_realloc_overlap_bytes,
};
use crate::platform::{
    StagedFileEvidence, open_child_dir_nofollow, open_child_file_nofollow, open_source_root_dir,
};
use crate::source_dir_audit::open_verified_dir_path;
use crate::{
    FileIdentity, ManifestMemoryPermit, OpenFilePermit, ResourceBudgetManager, TransferError,
    ValidatedFileName, ValidatedRelPath,
};

pub use crate::source_dir_audit::DirHandleCache;

/// Audited kernel metadata for a scanned source directory (`P1-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedDirMeta {
    pub evidence: StagedFileEvidence,
    pub children_digest: [u8; 32],
    pub children_count: usize,
}

/// Ownership-safe, handle-pinned sender folder scan plan (`INV-FS-05`, `P1-01`..`P1-06`).
pub struct ScannedFolderPlan {
    pub(crate) root_path: PathBuf,
    pub(crate) pinned_root: Dir,
    pub(crate) root_name: ValidatedFileName,
    pub(crate) root_evidence: StagedFileEvidence,
    pub(crate) root_children_digest: [u8; 32],
    pub(crate) root_children_count: usize,
    pub(crate) dirs: Vec<ValidatedRelPath>,
    pub(crate) dir_meta: Vec<ScannedDirMeta>,
    pub(crate) dir_identity_index: HashMap<String, FileIdentity>,
    pub(crate) files: Vec<ManifestFileEntry>,
    pub(crate) file_evidence: Vec<StagedFileEvidence>,
    pub(crate) total_bytes: u64,
    pub(crate) manifest_bytes: u64,
    pub(crate) manifest_hash: [u8; 32],
    pub(crate) _root_permit: OpenFilePermit,
    pub(crate) _memory_permit: ManifestMemoryPermit,
}

type PendingDirItem = Option<(ValidatedRelPath, usize)>;

fn push_vec_budgeted<T>(
    vec: &mut Vec<T>,
    val: T,
    max_entries: usize,
    tracked: &mut usize,
    permit: &mut ManifestMemoryPermit,
    budgets: &ResourceBudgetManager,
) -> Result<(), TransferError> {
    let g = plan_vec_growth(vec.len(), vec.capacity(), max_entries);
    if g > 0 {
        let ov = vec_realloc_overlap_bytes::<T>(vec.capacity(), g);
        *tracked = tracked.saturating_add(g.saturating_mul(size_of::<T>()));
        grow_permit_to(permit, *tracked)?;
        let _ov = (ov > 0)
            .then(|| budgets.try_reserve_manifest_memory(ov))
            .transpose()?;
        vec.reserve_exact(g);
    }
    vec.push(val);
    Ok(())
}

impl ScannedFolderPlan {
    pub fn root_path(&self) -> &Path {
        &self.root_path
    }
    pub fn root_name(&self) -> &ValidatedFileName {
        &self.root_name
    }
    pub fn root_evidence(&self) -> &StagedFileEvidence {
        &self.root_evidence
    }
    pub fn dirs(&self) -> &[ValidatedRelPath] {
        &self.dirs
    }
    pub fn dir_meta(&self) -> &[ScannedDirMeta] {
        &self.dir_meta
    }
    pub fn files(&self) -> &[ManifestFileEntry] {
        &self.files
    }
    pub fn file_evidence(&self) -> &[StagedFileEvidence] {
        &self.file_evidence
    }
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
    pub fn manifest_bytes(&self) -> u64 {
        self.manifest_bytes
    }
    pub fn manifest_hash(&self) -> [u8; 32] {
        self.manifest_hash
    }
    pub fn accounted_bytes(&self) -> usize {
        self._memory_permit.bytes()
    }

    /// Cancellably scan `root_path` using O(1) open handles, strict no-follow handle-relative
    /// descent, cross-device/volume mount rejection, hardlink rejection, Unicode D145 collision
    /// detection, and pre-allocation working-set memory accounting (`P1-01`..`P1-06`).
    pub fn scan(
        root_path: &Path,
        budgets: ResourceBudgetManager,
        cancel: &AtomicBool,
    ) -> Result<Self, TransferError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        let raw_name = root_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                TransferError::InvalidFileName("folder path lacks valid UTF-8 name".into())
            })?;
        let root_name = ValidatedFileName::parse(raw_name)?;
        let root_permit = budgets.try_acquire_open_file()?;
        let (pinned_root, root_evidence) = open_source_root_dir(root_path)?;

        let cfg = budgets.config().clone();
        let max_entries = usize::try_from(cfg.max_folder_entries).unwrap_or(usize::MAX);
        let mut retained_tracked = root_name.capacity_bytes() + root_path.as_os_str().len();
        let mut retained_permit = budgets.try_reserve_manifest_memory(retained_tracked)?;
        let mut scratch_tracked = FIXED_DECODE_SCRATCH_BYTES + size_of::<PendingDirItem>();
        let mut scratch_permit = budgets.try_reserve_manifest_memory(scratch_tracked)?;

        let mut dir_pairs: Vec<(ValidatedRelPath, ScannedDirMeta)> = Vec::new();
        let mut file_pairs: Vec<(ManifestFileEntry, StagedFileEvidence)> = Vec::new();
        let mut dir_id_map: HashMap<String, FileIdentity> = HashMap::new();
        let mut seen_dir_ids: HashSet<FileIdentity> = HashSet::new();
        let mut seen_file_ids: HashSet<FileIdentity> = HashSet::new();
        let mut collision_set: HashSet<String> = HashSet::new();
        let (init_sd, _) = hashset_table_budget(&seen_dir_ids);
        scratch_tracked = scratch_tracked.saturating_add(init_sd);
        grow_permit_to(&mut scratch_permit, scratch_tracked)?;
        seen_dir_ids.insert(root_evidence.identity);

        let mut pending_dirs: Vec<PendingDirItem> = vec![None];
        let mut root_children_digest = [0u8; 32];
        let mut root_children_count = 0usize;
        let mut total_bytes = 0u64;
        let mut total_entries = 0u64;

        while let Some(cur_item) = pending_dirs.pop() {
            if cancel.load(Ordering::Relaxed) {
                return Err(TransferError::Cancelled);
            }
            let opened_sub = match &cur_item {
                None => None,
                Some((rel, _)) => Some(open_verified_dir_path(
                    &pinned_root,
                    rel,
                    root_evidence.identity,
                    &dir_id_map,
                    &budgets,
                )?),
            };
            let cur_dir_ref = opened_sub.as_ref().map_or(&pinned_root, |(d, _)| d);
            let remaining =
                max_entries.saturating_sub(usize::try_from(total_entries).unwrap_or(usize::MAX));
            let (child_names, child_names_permit) =
                match read_sorted_child_names_bounded(cur_dir_ref, remaining, &budgets, cancel)? {
                    BoundedChildNames::Complete { names, _permit } => (names, _permit),
                    BoundedChildNames::ExceededLimit => {
                        return Err(TransferError::BudgetExceeded(format!(
                            "folder entry count exceeds max_folder_entries ({})",
                            cfg.max_folder_entries
                        )));
                    }
                };
            let digest = compute_children_digest(&child_names);
            let count = child_names.len();
            match &cur_item {
                None => {
                    root_children_digest = digest;
                    root_children_count = count;
                }
                Some((_, dir_idx)) => {
                    dir_pairs[*dir_idx].1.children_digest = digest;
                    dir_pairs[*dir_idx].1.children_count = count;
                }
            }

            let mut subdirs_to_push: Vec<(ValidatedRelPath, usize)> = Vec::new();
            let mut sub_vec_tracked = 0usize;
            let mut sub_vec_permit = budgets.try_reserve_manifest_memory(0)?;
            for child in child_names {
                if cancel.load(Ordering::Relaxed) {
                    return Err(TransferError::Cancelled);
                }
                ValidatedFileName::parse(&child)?;
                let rel_str = match &cur_item {
                    None => child.clone(),
                    Some((parent, _)) => format!("{}/{child}", parent.as_str()),
                };
                let rel_path = ValidatedRelPath::parse(&rel_str, cfg.max_folder_depth)?;
                total_entries = total_entries
                    .checked_add(1)
                    .ok_or_else(|| TransferError::BudgetExceeded("folder entry overflow".into()))?;
                if total_entries > cfg.max_folder_entries {
                    return Err(TransferError::BudgetExceeded(format!(
                        "folder entry count exceeds max_folder_entries ({})",
                        cfg.max_folder_entries
                    )));
                }

                let ckey = normalized_collision_path(&rel_path);
                let (c_perm, c_ov) = hashset_insert_budget(&collision_set, ckey.capacity());
                scratch_tracked = scratch_tracked.saturating_add(c_perm);
                grow_permit_to(&mut scratch_permit, scratch_tracked)?;
                {
                    let _ov = (c_ov > 0)
                        .then(|| budgets.try_reserve_manifest_memory(c_ov))
                        .transpose()?;
                    if !collision_set.insert(ckey) {
                        return Err(TransferError::InvalidFileName(format!(
                            "case or Unicode D145 collision detected for `{}`",
                            rel_path.display_escaped()
                        )));
                    }
                }

                let lmeta = cur_dir_ref.symlink_metadata(&child).map_err(|e| {
                    TransferError::UnsupportedSourceType(format!("inspect `{child}` failed: {e}"))
                })?;
                if lmeta.is_symlink() {
                    return Err(TransferError::UnsupportedSourceType(format!(
                        "symlink `{}` forbidden in folder transfer",
                        rel_path.display_escaped()
                    )));
                }
                let _child_permit = budgets.try_acquire_open_file()?;
                if lmeta.is_dir() {
                    let (child_dir, ev) =
                        open_child_dir_nofollow(cur_dir_ref, &child, Some(root_evidence.identity))?;
                    drop(child_dir);
                    let (sd_perm, sd_ov) = hashset_table_budget(&seen_dir_ids);
                    let growth =
                        plan_vec_growth(dir_pairs.len(), dir_pairs.capacity(), max_entries);
                    let vec_ov = vec_realloc_overlap_bytes::<(ValidatedRelPath, ScannedDirMeta)>(
                        dir_pairs.capacity(),
                        growth,
                    );
                    scratch_tracked = scratch_tracked.saturating_add(
                        sd_perm
                            + growth
                                .saturating_mul(size_of::<(ValidatedRelPath, ScannedDirMeta)>())
                            + rel_path.capacity_bytes(),
                    );
                    grow_permit_to(&mut scratch_permit, scratch_tracked)?;
                    let id_key = rel_path.as_str().to_owned();
                    let (hm_perm, hm_ov) = hashmap_insert_budget(&dir_id_map, id_key.capacity());
                    retained_tracked =
                        retained_tracked.saturating_add(rel_path.capacity_bytes() + hm_perm);
                    grow_permit_to(&mut retained_permit, retained_tracked)?;
                    let dir_idx = {
                        let ov = sd_ov.max(vec_ov).max(hm_ov);
                        let _ov = (ov > 0)
                            .then(|| budgets.try_reserve_manifest_memory(ov))
                            .transpose()?;
                        if !seen_dir_ids.insert(ev.identity) {
                            return Err(TransferError::UnsupportedSourceType(format!(
                                "directory cycle or duplicate dir identity at `{}`",
                                rel_path.display_escaped()
                            )));
                        }
                        if growth > 0 {
                            dir_pairs.reserve_exact(growth);
                        }
                        dir_id_map.insert(id_key, ev.identity);
                        let idx = dir_pairs.len();
                        dir_pairs.push((
                            rel_path.clone(),
                            ScannedDirMeta {
                                evidence: ev,
                                children_digest: [0; 32],
                                children_count: 0,
                            },
                        ));
                        idx
                    };
                    push_vec_budgeted(
                        &mut subdirs_to_push,
                        (rel_path, dir_idx),
                        max_entries,
                        &mut sub_vec_tracked,
                        &mut sub_vec_permit,
                        &budgets,
                    )?;
                } else {
                    let (child_file, ev) = open_child_file_nofollow(
                        cur_dir_ref,
                        &child,
                        Some(root_evidence.identity),
                        true,
                    )?;
                    drop(child_file);
                    total_bytes = total_bytes.checked_add(ev.size).ok_or_else(|| {
                        TransferError::InvalidFileName("folder total_bytes overflow".into())
                    })?;
                    let (sf_perm, sf_ov) = hashset_table_budget(&seen_file_ids);
                    let growth =
                        plan_vec_growth(file_pairs.len(), file_pairs.capacity(), max_entries);
                    let vec_ov = vec_realloc_overlap_bytes::<(ManifestFileEntry, StagedFileEvidence)>(
                        file_pairs.capacity(),
                        growth,
                    );
                    scratch_tracked = scratch_tracked.saturating_add(
                        sf_perm
                            + growth
                                .saturating_mul(
                                    size_of::<(ManifestFileEntry, StagedFileEvidence)>(),
                                ),
                    );
                    grow_permit_to(&mut scratch_permit, scratch_tracked)?;
                    retained_tracked = retained_tracked.saturating_add(rel_path.capacity_bytes());
                    grow_permit_to(&mut retained_permit, retained_tracked)?;
                    {
                        let ov = sf_ov.max(vec_ov);
                        let _ov = (ov > 0)
                            .then(|| budgets.try_reserve_manifest_memory(ov))
                            .transpose()?;
                        if !seen_file_ids.insert(ev.identity) {
                            return Err(TransferError::UnsupportedSourceType(format!(
                                "hardlinked file `{}` forbidden in folder transfer",
                                rel_path.display_escaped()
                            )));
                        }
                        if growth > 0 {
                            file_pairs.reserve_exact(growth);
                        }
                        file_pairs.push((
                            ManifestFileEntry {
                                path: rel_path,
                                size: ev.size,
                            },
                            ev,
                        ));
                    }
                }
            }
            drop(child_names_permit);
            drop(opened_sub);
            for sub in subdirs_to_push.into_iter().rev() {
                push_vec_budgeted(
                    &mut pending_dirs,
                    Some(sub),
                    max_entries,
                    &mut scratch_tracked,
                    &mut scratch_permit,
                    &budgets,
                )?;
            }
            drop(sub_vec_permit);
        }

        drop((seen_dir_ids, seen_file_ids, collision_set, pending_dirs));
        dir_pairs.sort_unstable_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        file_pairs.sort_unstable_by(|a, b| a.0.path.as_str().cmp(b.0.path.as_str()));
        let split_vecs_bytes = dir_pairs.len()
            * (size_of::<ValidatedRelPath>() + size_of::<ScannedDirMeta>())
            + file_pairs.len() * (size_of::<ManifestFileEntry>() + size_of::<StagedFileEvidence>());
        retained_tracked = retained_tracked.saturating_add(split_vecs_bytes);
        grow_permit_to(&mut retained_permit, retained_tracked)?;

        let (mut dirs, mut dir_meta) = (
            Vec::with_capacity(dir_pairs.len()),
            Vec::with_capacity(dir_pairs.len()),
        );
        for (p, m) in dir_pairs {
            dirs.push(p);
            dir_meta.push(m);
        }
        let (mut files, mut file_evidence) = (
            Vec::with_capacity(file_pairs.len()),
            Vec::with_capacity(file_pairs.len()),
        );
        for (f, e) in file_pairs {
            files.push(f);
            file_evidence.push(e);
        }
        drop(scratch_permit);
        let (manifest_bytes, manifest_hash) =
            compute_manifest_digest(&root_name, &dirs, &files, &budgets)?;

        Ok(Self {
            root_path: root_path.to_path_buf(),
            pinned_root,
            root_name,
            root_evidence,
            root_children_digest,
            root_children_count,
            dirs,
            dir_meta,
            dir_identity_index: dir_id_map,
            files,
            file_evidence,
            total_bytes,
            manifest_bytes,
            manifest_hash,
            _root_permit: root_permit,
            _memory_permit: retained_permit,
        })
    }
}
