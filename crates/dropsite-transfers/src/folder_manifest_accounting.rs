use std::collections::{HashMap, HashSet};
use std::mem::size_of;

use dropsite_protocol::MAX_MANIFEST_RECORD_BYTES;

use crate::{ManifestMemoryPermit, TransferError, ValidatedRelPath};

pub(crate) const MANIFEST_PERMIT_TRANCHE_BYTES: usize = 64 * 1024;

/// Fixed upfront decoder scratch reservation (`192 KiB`, 0.3% of the 64 MiB default cap) covering
/// `partial_rec` (4,608 B), worst-case Unicode D145 3x path expansion, AND even worst-case
/// malformed CBOR `ciborium::Value` trees at `MAX_CBOR_COLLECTION_ITEMS` (`1,024`, empirically
/// measured at `147,744` B peak via `#[global_allocator]`, `P2-01`).
pub const FIXED_DECODE_SCRATCH_BYTES: usize = 192 * 1024;

pub(crate) fn validate_rec_len(rec_len: usize) -> Result<(), TransferError> {
    if rec_len == 0 || rec_len > MAX_MANIFEST_RECORD_BYTES {
        return Err(TransferError::InvalidFileName(format!(
            "manifest record length {rec_len} out of bounds"
        )));
    }
    Ok(())
}

/// Compute exact pre-allocation growth delta for `Vec::reserve_exact`, capped at the declared
/// entry count so we never pre-allocate untrusted counts upfront AND never double past the target.
pub(crate) fn plan_vec_growth(len: usize, cap: usize, declared_max: usize) -> usize {
    if len < cap {
        return 0;
    }
    let next = if cap == 0 {
        64
    } else {
        cap.saturating_mul(2)
    }
    .min(declared_max)
    .max(len + 1);
    next.saturating_sub(cap)
}

/// Transient old-buffer overlap bytes held simultaneously with the newly allocated buffer during a
/// non-in-place `Vec::reserve_exact` reallocation (`P1-01`).
pub(crate) fn vec_realloc_overlap_bytes<T>(old_cap: usize, growth: usize) -> usize {
    if growth == 0 || old_cap == 0 {
        0
    } else {
        old_cap.saturating_mul(size_of::<T>())
    }
}

/// Pre-insert heap budget for `HashSet<String>` (`P1-01`).
pub(crate) fn hashset_insert_budget(set: &HashSet<String>, key_cap: usize) -> (usize, usize) {
    hashtable_insert_budget::<String>(set.len(), set.capacity(), key_cap)
}

/// Pre-insert heap budget for any `HashSet<T>` with inline elements (e.g. `HashSet<FileIdentity>`).
pub(crate) fn hashset_table_budget<T>(set: &HashSet<T>) -> (usize, usize) {
    hashtable_insert_budget::<T>(set.len(), set.capacity(), 0)
}

/// Pre-insert heap budget for any `HashMap<K, V>` (`extra_heap` covers heap key/value allocations).
pub(crate) fn hashmap_insert_budget<K, V>(
    map: &HashMap<K, V>,
    extra_heap: usize,
) -> (usize, usize) {
    hashtable_insert_budget::<(K, V)>(map.len(), map.capacity(), extra_heap)
}

/// Pre-insert heap budget for a hashbrown power-of-two bucket table at 7/8 load factor.
/// Returns `(permanent_delta, transient_rehash_overlap)` accounting for the old bucket table
/// remaining allocated while the new table is allocated and populated (`P1-01`, `P2-02`).
fn hashtable_insert_budget<E>(len: usize, cap: usize, extra_heap: usize) -> (usize, usize) {
    if len < cap {
        return (extra_heap, 0);
    }
    let old_buckets = hashset_buckets(cap);
    let next_buckets = if old_buckets == 0 { 8 } else { old_buckets * 2 };
    let stride = size_of::<E>() + 1;
    let old_table_bytes = if old_buckets == 0 {
        0
    } else {
        old_buckets.saturating_mul(stride).saturating_add(32)
    };
    let new_table_bytes = next_buckets.saturating_mul(stride).saturating_add(32);
    let permanent_delta = new_table_bytes
        .saturating_sub(old_table_bytes)
        .saturating_add(extra_heap);
    (permanent_delta, old_table_bytes)
}

fn hashset_buckets(cap: usize) -> usize {
    if cap == 0 {
        0
    } else {
        ((cap * 8) / 7).next_power_of_two().max(4)
    }
}

/// Grow `permit` to at least `target` bytes using amortized 64 KiB tranches with exact fallback
/// near the global `max_manifest_memory_bytes` ceiling.
pub(crate) fn grow_permit_to(
    permit: &mut ManifestMemoryPermit,
    target: usize,
) -> Result<(), TransferError> {
    if target <= permit.bytes() {
        return Ok(());
    }
    let need = target - permit.bytes();
    let tranche = need.max(MANIFEST_PERMIT_TRANCHE_BYTES);
    if permit.try_grow(tranche).is_ok() {
        return Ok(());
    }
    if tranche > need {
        permit.try_grow(need)?;
        return Ok(());
    }
    Err(TransferError::BudgetExceeded(
        "max_manifest_memory_bytes limit reached".into(),
    ))
}

pub(crate) fn check_order_and_parent(
    prev: Option<&str>,
    rel: &ValidatedRelPath,
    dir_exact_set: &HashSet<String>,
    kind: &str,
) -> Result<(), TransferError> {
    if prev.is_some_and(|p| p >= rel.as_str()) {
        return Err(TransferError::InvalidFileName(format!(
            "manifest {kind} entries not in strictly ascending UTF-8 order"
        )));
    }
    if let Some(parent) = rel.parent()
        && !dir_exact_set.contains(parent)
    {
        return Err(TransferError::InvalidFileName(format!(
            "manifest {kind} missing declared parent directory"
        )));
    }
    Ok(())
}
