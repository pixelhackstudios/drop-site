use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};

use cap_std::fs::Dir;

use crate::folder_manifest_accounting::{
    grow_permit_to, plan_vec_growth, vec_realloc_overlap_bytes,
};
use crate::{ManifestMemoryPermit, ResourceBudgetManager, TransferError};

/// Result of budget-aware, entry-capped directory enumeration (`P1-01`, `P1-06`).
pub(crate) enum BoundedChildNames {
    Complete {
        names: Vec<String>,
        _permit: ManifestMemoryPermit,
    },
    ExceededLimit,
}

/// Budget-aware, entry-capped directory enumeration (`P1-01`, `P1-06`).
/// Enforces `max_entries` AND reserves `Vec<String>` growth, reallocation overlap, string
/// capacities, and the directory enumerator handle permit BEFORE collecting entries.
pub(crate) fn read_sorted_child_names_bounded(
    dir: &Dir,
    max_entries: usize,
    budgets: &ResourceBudgetManager,
    cancel: &AtomicBool,
) -> Result<BoundedChildNames, TransferError> {
    let mut names: Vec<String> = Vec::new();
    let mut tracked = 0usize;
    let mut permit = budgets.try_reserve_manifest_memory(0)?;
    {
        let _enum_permit = budgets.try_acquire_open_file()?;
        let entries = dir
            .entries()
            .map_err(|e| TransferError::Io(format!("read directory failed: {e}")))?;
        for entry_res in entries {
            if cancel.load(Ordering::Relaxed) {
                return Err(TransferError::Cancelled);
            }
            if names.len() >= max_entries {
                return Ok(BoundedChildNames::ExceededLimit);
            }
            let entry = entry_res
                .map_err(|e| TransferError::Io(format!("read directory entry failed: {e}")))?;
            let s = entry.file_name().into_string().map_err(|_| {
                TransferError::InvalidFileName("non-UTF-8 entry name in folder".into())
            })?;
            let growth = plan_vec_growth(names.len(), names.capacity(), max_entries);
            let overlap = vec_realloc_overlap_bytes::<String>(names.capacity(), growth);
            let delta = s
                .capacity()
                .saturating_add(growth.saturating_mul(size_of::<String>()));
            tracked = tracked.saturating_add(delta);
            grow_permit_to(&mut permit, tracked)?;
            if growth > 0 {
                let _ov = (overlap > 0)
                    .then(|| budgets.try_reserve_manifest_memory(overlap))
                    .transpose()?;
                names.reserve_exact(growth);
            }
            names.push(s);
        }
    }
    names.sort_unstable();
    Ok(BoundedChildNames::Complete {
        names,
        _permit: permit,
    })
}

pub(crate) fn compute_children_digest(sorted_names: &[String]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("dropsite-v1-dir-children");
    hasher.update(&(sorted_names.len() as u64).to_be_bytes());
    for name in sorted_names {
        hasher.update(&(name.len() as u32).to_be_bytes());
        hasher.update(name.as_bytes());
    }
    *hasher.finalize().as_bytes()
}
