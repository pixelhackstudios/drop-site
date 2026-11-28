use std::cell::Cell;
use std::io::ErrorKind;
use std::sync::{Condvar, Mutex};

use cap_std::fs::Dir;

use crate::budget_config::{
    DEFAULT_EMERGENCY_CLEANUP_HANDLE_ALLOWANCE, MAX_CLEANUP_HANDLES_PER_OP,
};
use crate::platform::{
    OpenChildDirOutcome, open_child_dir_nofollow_classified, remove_non_dir_or_reparse_entry,
};
use crate::{FileIdentity, TransferError};

/// Bounded subdirectory batch per directory scan pass so cleanup memory stays O(depth * batch)
/// even for adversarial wide directories, while open OS handles stay strictly O(1) (<= 3).
const CLEANUP_SUBDIR_BATCH: usize = 64;

#[derive(Default)]
struct CleanupAllowanceState {
    active_ops: usize,
    active_handles: usize,
    peak_handles: usize,
}

/// Process-side bounded emergency cleanup handle allowance (`P1-04`), distinct from ordinary
/// `ResourceBudgetManager::max_open_files` permits so cleanup can never deadlock when transfer
/// handle budgets saturate while capping worst-case concurrent cleanup OS handles.
pub(crate) struct EmergencyCleanupAllowance {
    max_handles: usize,
    max_ops: usize,
    state: Mutex<CleanupAllowanceState>,
    cv: Condvar,
}

impl Default for EmergencyCleanupAllowance {
    fn default() -> Self {
        Self::new(DEFAULT_EMERGENCY_CLEANUP_HANDLE_ALLOWANCE)
    }
}

impl EmergencyCleanupAllowance {
    pub(crate) fn new(max_handles: usize) -> Self {
        let max_ops = (max_handles / MAX_CLEANUP_HANDLES_PER_OP).max(1);
        Self {
            max_handles: max_ops * MAX_CLEANUP_HANDLES_PER_OP,
            max_ops,
            state: Mutex::new(CleanupAllowanceState::default()),
            cv: Condvar::new(),
        }
    }

    pub(crate) fn max_handles(&self) -> usize {
        self.max_handles
    }

    pub(crate) fn active_handles(&self) -> usize {
        self.state
            .lock()
            .expect("cleanup allowance lock poisoned")
            .active_handles
    }

    pub(crate) fn peak_handles(&self) -> usize {
        self.state
            .lock()
            .expect("cleanup allowance lock poisoned")
            .peak_handles
    }

    pub(crate) fn enter_op(&self) -> CleanupOpGuard<'_> {
        let mut st = self.state.lock().expect("cleanup allowance lock poisoned");
        while st.active_ops >= self.max_ops {
            st = self.cv.wait(st).expect("cleanup allowance lock poisoned");
        }
        st.active_ops += 1;
        CleanupOpGuard {
            allowance: self,
            op_handles: Cell::new(0),
        }
    }
}

pub(crate) struct CleanupOpGuard<'a> {
    allowance: &'a EmergencyCleanupAllowance,
    op_handles: Cell<usize>,
}

impl<'a> CleanupOpGuard<'a> {
    pub(crate) fn acquire_handle(&self) -> CleanupHandlePermit<'_> {
        let next = self.op_handles.get() + 1;
        debug_assert!(
            next <= MAX_CLEANUP_HANDLES_PER_OP,
            "cleanup op exceeded MAX_CLEANUP_HANDLES_PER_OP ({next} > {MAX_CLEANUP_HANDLES_PER_OP})"
        );
        self.op_handles.set(next);
        let mut st = self
            .allowance
            .state
            .lock()
            .expect("cleanup allowance lock poisoned");
        st.active_handles += 1;
        st.peak_handles = st.peak_handles.max(st.active_handles);
        CleanupHandlePermit { op: self }
    }
}

impl Drop for CleanupOpGuard<'_> {
    fn drop(&mut self) {
        let mut st = self
            .allowance
            .state
            .lock()
            .expect("cleanup allowance lock poisoned");
        st.active_ops = st.active_ops.saturating_sub(1);
        self.allowance.cv.notify_one();
    }
}

pub(crate) struct CleanupHandlePermit<'a> {
    op: &'a CleanupOpGuard<'a>,
}

impl Drop for CleanupHandlePermit<'_> {
    fn drop(&mut self) {
        self.op
            .op_handles
            .set(self.op.op_handles.get().saturating_sub(1));
        let mut st = self
            .op
            .allowance
            .state
            .lock()
            .expect("cleanup allowance lock poisoned");
        st.active_handles = st.active_handles.saturating_sub(1);
    }
}

/// Iteratively remove a confined directory tree without following symlinks, junctions, or reparse
/// points (`P1-04`, `P1-05`). Holds at most 3 emergency cleanup handles simultaneously regardless
/// of nesting depth and never acquires `ResourceBudgetManager` permits (deadlock-free).
pub(crate) fn remove_dir_tree_confined(
    parent: &Dir,
    name: &str,
    expected_dev: Option<FileIdentity>,
    op: &CleanupOpGuard<'_>,
) -> Result<(), TransferError> {
    let root_permit = op.acquire_handle();
    let (root_dir, root_ev) = match open_child_dir_nofollow_classified(parent, name, expected_dev)?
    {
        OpenChildDirOutcome::NotFound => return Ok(()),
        OpenChildDirOutcome::NotDirectoryOrLink(_) => {
            drop(root_permit);
            return remove_non_dir_or_reparse_entry(parent, name);
        }
        OpenChildDirOutcome::Opened(d, ev) => (d, ev),
    };

    let mut stack: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(cur_path) = stack.last().cloned() {
        let opened = match open_rel_path_nofollow(&root_dir, &cur_path, root_ev.identity, op)? {
            RelOpenResult::Root => None,
            RelOpenResult::Dir(d, p) => Some((d, p)),
            RelOpenResult::NotFound => {
                stack.pop();
                continue;
            }
            RelOpenResult::LeafNotDirOrLink { parent_dir, leaf } => {
                let p_ref = parent_dir.as_ref().map_or(&root_dir, |(d, _)| d);
                remove_non_dir_or_reparse_entry(p_ref, &leaf)?;
                drop(parent_dir);
                stack.pop();
                continue;
            }
        };
        let cur_dir = opened.as_ref().map_or(&root_dir, |(d, _)| d);
        let mut subdirs: Vec<String> = Vec::new();
        {
            let _entries_permit = op.acquire_handle();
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
                match open_rel_path_nofollow(&root_dir, parent_segs, root_ev.identity, op)? {
                    RelOpenResult::Root => remove_dir_if_present(&root_dir, leaf)?,
                    RelOpenResult::Dir(pdir, _p) => remove_dir_if_present(&pdir, leaf)?,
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

    drop((root_dir, root_permit));
    remove_dir_if_present(parent, name)
}

enum RelOpenResult<'a> {
    Root,
    Dir(Dir, CleanupHandlePermit<'a>),
    NotFound,
    LeafNotDirOrLink {
        parent_dir: Option<(Dir, CleanupHandlePermit<'a>)>,
        leaf: String,
    },
}

fn open_rel_path_nofollow<'a>(
    root: &Dir,
    segs: &[String],
    root_id: FileIdentity,
    op: &'a CleanupOpGuard<'a>,
) -> Result<RelOpenResult<'a>, TransferError> {
    if segs.is_empty() {
        return Ok(RelOpenResult::Root);
    }
    let mut cur: Option<(Dir, CleanupHandlePermit<'a>)> = None;
    for (idx, seg) in segs.iter().enumerate() {
        let is_last = idx + 1 == segs.len();
        let parent_ref = cur.as_ref().map_or(root, |(d, _)| d);
        let next_permit = op.acquire_handle();
        match open_child_dir_nofollow_classified(parent_ref, seg, Some(root_id))? {
            OpenChildDirOutcome::Opened(next, _) => cur = Some((next, next_permit)),
            OpenChildDirOutcome::NotFound => return Ok(RelOpenResult::NotFound),
            OpenChildDirOutcome::NotDirectoryOrLink(_) => {
                drop(next_permit);
                if is_last {
                    return Ok(RelOpenResult::LeafNotDirOrLink {
                        parent_dir: cur,
                        leaf: seg.clone(),
                    });
                }
                return Ok(RelOpenResult::NotFound);
            }
        }
    }
    let (dir, permit) = cur.expect("segs non-empty");
    Ok(RelOpenResult::Dir(dir, permit))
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
