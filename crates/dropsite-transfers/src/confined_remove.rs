use std::io::ErrorKind;

use cap_std::fs::Dir;

use crate::platform::{
    OpenChildDirOutcome, open_child_dir_nofollow_classified, remove_non_dir_or_reparse_entry,
};
use crate::{FileIdentity, TransferError};

/// Bounded subdirectory batch per directory scan pass so cleanup memory stays O(depth * batch)
/// even for adversarial wide directories, while open OS handles stay strictly O(1) (<= 3).
const CLEANUP_SUBDIR_BATCH: usize = 64;

/// Iteratively remove a confined directory tree without following symlinks, junctions, or reparse
/// points (`P1-05`, `P1-06`). Holds at most 3 open handles simultaneously regardless of nesting
/// depth and never acquires `ResourceBudgetManager` permits (so cleanup cannot deadlock).
pub(crate) fn remove_dir_tree_confined(
    parent: &Dir,
    name: &str,
    expected_dev: Option<FileIdentity>,
) -> Result<(), TransferError> {
    let (root_dir, root_ev) = match open_child_dir_nofollow_classified(parent, name, expected_dev)? {
        OpenChildDirOutcome::NotFound => return Ok(()),
        OpenChildDirOutcome::NotDirectoryOrLink(_) => {
            return remove_non_dir_or_reparse_entry(parent, name);
        }
        OpenChildDirOutcome::Opened(d, ev) => (d, ev),
    };

    let mut stack: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(cur_path) = stack.last().cloned() {
        let opened = match open_rel_path_nofollow(&root_dir, &cur_path, root_ev.identity)? {
            RelOpenResult::Root => None,
            RelOpenResult::Dir(d) => Some(d),
            RelOpenResult::NotFound => {
                stack.pop();
                continue;
            }
            RelOpenResult::LeafNotDirOrLink { parent_dir, leaf } => {
                remove_non_dir_or_reparse_entry(&parent_dir, &leaf)?;
                drop(parent_dir);
                stack.pop();
                continue;
            }
        };
        let cur_dir = opened.as_ref().unwrap_or(&root_dir);
        let mut subdirs: Vec<String> = Vec::new();
        {
            let entries = cur_dir
                .entries()
                .map_err(|e| TransferError::Io(format!("list staged dir failed: {e}")))?;
            for entry_res in entries {
                let fname = entry_res
                    .map_err(|e| TransferError::Io(format!("read staged entry failed: {e}")))?
                    .file_name();
                let seg = match fname.into_string() {
                    Ok(s) => s,
                    Err(raw) => {
                        if let Err(e) = cur_dir.remove_file(&raw)
                            && e.kind() != ErrorKind::NotFound
                        {
                            return Err(TransferError::Io(format!(
                                "unlink non-UTF-8 staged entry failed: {e}"
                            )));
                        }
                        continue;
                    }
                };
                let meta = match cur_dir.symlink_metadata(&seg) {
                    Ok(m) => m,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(TransferError::Io(format!(
                            "stat staged entry `{seg}` failed: {e}"
                        )));
                    }
                };
                if meta.is_symlink() || !meta.is_dir() {
                    remove_non_dir_or_reparse_entry(cur_dir, &seg)?;
                } else if subdirs.len() < CLEANUP_SUBDIR_BATCH {
                    subdirs.push(seg);
                }
            }
        }
        drop(opened);

        if subdirs.is_empty() {
            stack.pop();
            if let Some((leaf, parent_segs)) = cur_path.split_last() {
                match open_rel_path_nofollow(&root_dir, parent_segs, root_ev.identity)? {
                    RelOpenResult::Root => remove_dir_if_present(&root_dir, leaf)?,
                    RelOpenResult::Dir(pdir) => remove_dir_if_present(&pdir, leaf)?,
                    RelOpenResult::NotFound | RelOpenResult::LeafNotDirOrLink { .. } => {}
                }
            }
        } else {
            for sub in subdirs {
                let mut child_path = Vec::with_capacity(cur_path.len() + 1);
                child_path.extend(cur_path.iter().cloned());
                child_path.push(sub);
                stack.push(child_path);
            }
        }
    }

    drop(root_dir);
    remove_dir_if_present(parent, name)
}

enum RelOpenResult {
    Root,
    Dir(Dir),
    NotFound,
    LeafNotDirOrLink { parent_dir: Dir, leaf: String },
}

fn open_rel_path_nofollow(
    root: &Dir,
    segs: &[String],
    root_id: FileIdentity,
) -> Result<RelOpenResult, TransferError> {
    if segs.is_empty() {
        return Ok(RelOpenResult::Root);
    }
    let mut cur: Option<Dir> = None;
    for (idx, seg) in segs.iter().enumerate() {
        let is_last = idx + 1 == segs.len();
        let parent_ref = cur.as_ref().unwrap_or(root);
        match open_child_dir_nofollow_classified(parent_ref, seg, Some(root_id))? {
            OpenChildDirOutcome::Opened(next, _) => cur = Some(next),
            OpenChildDirOutcome::NotFound => return Ok(RelOpenResult::NotFound),
            OpenChildDirOutcome::NotDirectoryOrLink(_) => {
                if is_last {
                    let parent_dir = match cur {
                        Some(d) => d,
                        None => open_root_dup(root)?,
                    };
                    return Ok(RelOpenResult::LeafNotDirOrLink {
                        parent_dir,
                        leaf: seg.clone(),
                    });
                }
                return Ok(RelOpenResult::NotFound);
            }
        }
    }
    Ok(RelOpenResult::Dir(cur.expect("segs non-empty")))
}

fn open_root_dup(root: &Dir) -> Result<Dir, TransferError> {
    root.try_clone()
        .map_err(|e| TransferError::Io(format!("clone confined root dir failed: {e}")))
}

pub(crate) fn remove_dir_if_present(dir: &Dir, name: &str) -> Result<(), TransferError> {
    match dir.remove_dir(name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(TransferError::Io(format!(
            "remove staging dir `{name}` failed: {e}"
        ))),
    }
}
