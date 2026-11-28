use std::mem::size_of;
use std::sync::atomic::AtomicBool;

use cap_std::fs::Dir;
use dropsite_protocol::FolderTreeRootHasher;

use crate::dir_enum::{BoundedChildNames, read_sorted_child_names_bounded};
use crate::durability::{
    FolderFinalizationRecord, STREAM_HASH_BUF_BYTES, stream_blake3_file_with_buf,
};
use crate::folder_manifest::BudgetedFolderManifest;
use crate::platform::{open_child_dir_nofollow, open_child_file_nofollow};
use crate::source_dir_audit::DirHandleCache;
use crate::{FileIdentity, OpenFilePermit, ResourceBudgetManager, TransferError, ValidatedRelPath};

pub(crate) enum TreeVerifyResult {
    Verified,
    Diverged(String),
}

const CHILD_DIR_BIT: u32 = 1 << 31;

/// Budget-owned CSR child index (4 bytes/entry, zero path string duplication) for exact
/// handle-relative membership and content verification (`P1-02`, `P1-03`, `P1-06`).
pub(crate) fn verify_published_tree(
    published_root: &Dir,
    root_id: FileIdentity,
    manifest: &BudgetedFolderManifest,
    file_roots: &[[u8; 32]],
    record: &FolderFinalizationRecord,
    budgets: &ResourceBudgetManager,
) -> Result<TreeVerifyResult, TransferError> {
    let dirs = manifest.dirs();
    let files = manifest.files();
    let dir_slots = dirs.len() + 1;
    let total_entries = dirs.len() + files.len();
    // Simultaneously live CSR arrays: counts (D+1) + offsets (D+2) + cursor (D+1) + children (N)
    // = 3*D + 4 + N = 3*dir_slots + 1 + total_entries (`P1-03`).
    let csr_elems = dir_slots
        .checked_mul(3)
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(total_entries))
        .ok_or_else(|| TransferError::BudgetExceeded("recovery CSR index overflow".into()))?;
    let csr_bytes = csr_elems
        .checked_mul(size_of::<u32>())
        .ok_or_else(|| TransferError::BudgetExceeded("recovery CSR byte overflow".into()))?;
    let _csr_permit = budgets.try_reserve_manifest_memory(csr_bytes)?;

    let mut counts = vec![0u32; dir_slots];
    for d in dirs {
        counts[parent_slot(dirs, d.parent())?] += 1;
    }
    for f in files {
        counts[parent_slot(dirs, f.path.parent())?] += 1;
    }
    let mut offsets = vec![0u32; dir_slots + 1];
    for i in 0..dir_slots {
        offsets[i + 1] = offsets[i] + counts[i];
    }
    let mut cursor = offsets[..dir_slots].to_vec();
    let mut children = vec![0u32; total_entries];
    for (idx, d) in dirs.iter().enumerate() {
        let slot = parent_slot(dirs, d.parent())?;
        children[cursor[slot] as usize] = CHILD_DIR_BIT | (idx as u32);
        cursor[slot] += 1;
    }
    for (idx, f) in files.iter().enumerate() {
        let slot = parent_slot(dirs, f.path.parent())?;
        children[cursor[slot] as usize] = idx as u32;
        cursor[slot] += 1;
    }
    drop((counts, cursor));

    // 1. Verify exact directory membership for root (slot 0) and every canonical directory.
    let never_cancel = AtomicBool::new(false);
    for slot in 0..dir_slots {
        let start = offsets[slot] as usize;
        let end = offsets[slot + 1] as usize;
        let expected_slice = &mut children[start..end];
        expected_slice
            .sort_unstable_by(|a, b| child_name(dirs, files, *a).cmp(child_name(dirs, files, *b)));

        let opened = if slot == 0 {
            None
        } else {
            match open_rel_dir_nofollow(published_root, &dirs[slot - 1], root_id, budgets) {
                Ok(pair) => Some(pair),
                Err(TransferError::UnsupportedSourceType(msg)) => {
                    return Ok(TreeVerifyResult::Diverged(format!(
                        "directory `{}` missing or replaced: {msg}",
                        dirs[slot - 1].display_escaped()
                    )));
                }
                Err(e) => return Err(e),
            }
        };
        let cur_dir = opened.as_ref().map_or(published_root, |(d, _)| d);
        let label = if slot == 0 {
            "<root>"
        } else {
            dirs[slot - 1].as_str()
        };
        match read_sorted_child_names_bounded(
            cur_dir,
            expected_slice.len(),
            budgets,
            &never_cancel,
        )? {
            BoundedChildNames::ExceededLimit => {
                return Ok(TreeVerifyResult::Diverged(format!(
                    "directory membership grew at `{label}`"
                )));
            }
            BoundedChildNames::Complete { names, _permit } => {
                if names.len() != expected_slice.len()
                    || names
                        .iter()
                        .zip(expected_slice.iter())
                        .any(|(actual, exp)| actual.as_str() != child_name(dirs, files, *exp))
                {
                    return Ok(TreeVerifyResult::Diverged(format!(
                        "directory membership diverged at `{label}`"
                    )));
                }
            }
        }
        drop(opened);
    }
    drop((children, offsets, _csr_permit));

    // 2. Verify every canonical file's size and BLAKE3 root using cached O(1) parent handles
    //    and a single explicitly budgeted 64 KiB hashing scratch buffer (`P1-03`).
    let _hash_buf_permit = budgets.try_reserve_manifest_memory(STREAM_HASH_BUF_BYTES)?;
    let mut hash_buf = vec![0u8; STREAM_HASH_BUF_BYTES];
    let mut dir_cache = DirHandleCache::new();
    let mut tree_hasher = FolderTreeRootHasher::new(&record.manifest_hash);
    let mut total_bytes = 0u64;
    for (f, expected_root) in files.iter().zip(file_roots.iter()) {
        let parent_ref = match f.path.parent() {
            None => published_root,
            Some(p) => {
                let rel = ValidatedRelPath::parse(p, budgets.config().max_folder_depth)?;
                match dir_cache.get_or_open(p, || {
                    open_rel_dir_nofollow(published_root, &rel, root_id, budgets)
                }) {
                    Ok(d) => d,
                    Err(TransferError::UnsupportedSourceType(msg)) => {
                        return Ok(TreeVerifyResult::Diverged(format!(
                            "parent dir `{p}` replaced or missing: {msg}"
                        )));
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        let file_permit = budgets.try_acquire_open_file()?;
        let (mut file, _ev) =
            match open_child_file_nofollow(parent_ref, f.path.file_name(), Some(root_id), false) {
                Ok(pair) => pair,
                Err(TransferError::UnsupportedSourceType(msg)) => {
                    return Ok(TreeVerifyResult::Diverged(format!(
                        "published file `{}` replaced or missing: {msg}",
                        f.path.display_escaped()
                    )));
                }
                Err(e) => return Err(e),
            };
        let (actual_len, actual_hash) = stream_blake3_file_with_buf(&mut file, &mut hash_buf)?;
        drop((file, file_permit));
        if actual_len != f.size || actual_hash != *expected_root {
            return Ok(TreeVerifyResult::Diverged(format!(
                "published file `{}` content or size diverged",
                f.path.display_escaped()
            )));
        }
        total_bytes = total_bytes.saturating_add(actual_len);
        tree_hasher.push_file_root(&actual_hash);
    }
    dir_cache.clear();
    if total_bytes != record.total_bytes || tree_hasher.finalize() != record.tree_root {
        return Ok(TreeVerifyResult::Diverged(
            "published folder aggregate total_bytes or tree_root diverged".into(),
        ));
    }
    Ok(TreeVerifyResult::Verified)
}

fn parent_slot(dirs: &[ValidatedRelPath], parent: Option<&str>) -> Result<usize, TransferError> {
    match parent {
        None => Ok(0),
        Some(p) => dirs
            .binary_search_by(|d| d.as_str().cmp(p))
            .map(|idx| idx + 1)
            .map_err(|_| TransferError::Io(format!("validated parent `{p}` missing from dirs"))),
    }
}

fn child_name<'a>(
    dirs: &'a [ValidatedRelPath],
    files: &'a [crate::ManifestFileEntry],
    code: u32,
) -> &'a str {
    if (code & CHILD_DIR_BIT) != 0 {
        dirs[(code & !CHILD_DIR_BIT) as usize].file_name()
    } else {
        files[code as usize].path.file_name()
    }
}

fn open_rel_dir_nofollow(
    root: &Dir,
    rel: &ValidatedRelPath,
    root_id: FileIdentity,
    budgets: &ResourceBudgetManager,
) -> Result<(Dir, OpenFilePermit), TransferError> {
    let mut cur: Option<(Dir, OpenFilePermit)> = None;
    for seg in rel.segments() {
        let next_permit = budgets.try_acquire_open_file()?;
        let parent = cur.as_ref().map_or(root, |(d, _)| d);
        let (next, _) = open_child_dir_nofollow(parent, seg, Some(root_id))?;
        cur = Some((next, next_permit));
    }
    cur.ok_or_else(|| TransferError::InvalidFileName("empty relative dir".into()))
}
