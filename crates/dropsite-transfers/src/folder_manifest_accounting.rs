use std::collections::HashSet;
use std::mem::size_of;

use dropsite_protocol::MAX_MANIFEST_RECORD_BYTES;

use crate::{MAX_REL_PATH_BYTES, ManifestMemoryPermit, TransferError, ValidatedRelPath};

pub(crate) const MANIFEST_PERMIT_TRANCHE_BYTES: usize = 64 * 1024;

/// Fixed upfront scratch reservation covering `partial_rec` (4608 B), per-record CBOR `Value`
/// decode + round-trip canonicalization (~8x record limit), and per-path ICU4X D145 normalization
/// scratch (~8x `MAX_REL_PATH_BYTES`).
pub(crate) const FIXED_DECODE_SCRATCH_BYTES: usize =
    MAX_MANIFEST_RECORD_BYTES + (MAX_MANIFEST_RECORD_BYTES * 8) + (MAX_REL_PATH_BYTES * 8);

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

/// Conservative pre-insert heap delta for `HashSet<String>` (hashbrown power-of-two bucket table
/// at 7/8 load factor: `(size_of::<String>() + 1)` bytes/bucket + 16 SIMD control bytes).
pub(crate) fn hashset_insert_delta(set: &HashSet<String>, key_cap: usize) -> usize {
    let table_delta = if set.len() >= set.capacity() {
        let old_buckets = hashset_buckets(set.capacity());
        let next_buckets = if old_buckets == 0 { 8 } else { old_buckets * 2 };
        let ctrl_overhead = if old_buckets == 0 { 16 } else { 0 };
        (next_buckets - old_buckets) * (size_of::<String>() + 1) + ctrl_overhead
    } else {
        0
    };
    key_cap.saturating_add(table_delta)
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
