//! Test-only process exit at receiver checkpoint persistence boundaries.
//!
//! Compiled only with the `resume-test-hooks` feature, which reaches test
//! builds through dev-dependencies. `DROPSITE_TEST_EXIT_AT_CHECKPOINT` names a
//! boundary and the checkpoint ordinal, for example `renamed:2`; the process
//! exits immediately when that checkpoint reaches the boundary. This models an
//! abrupt process termination. It does not model loss of unsynchronized data.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckpointBoundary {
    /// Payload and proof synchronized, record not yet written.
    PayloadSynced,
    /// Temporary record written and synchronized, not yet renamed.
    TempSynced,
    /// Record renamed into place, directory not yet synchronized.
    Renamed,
    /// Directory synchronized.
    DirSynced,
}

#[cfg(feature = "resume-test-hooks")]
pub(crate) fn reached(boundary: CheckpointBoundary) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CHECKPOINTS: AtomicU64 = AtomicU64::new(0);
    let Ok(spec) = std::env::var("DROPSITE_TEST_EXIT_AT_CHECKPOINT") else {
        return;
    };
    let Some((name, ordinal)) = spec.split_once(':') else {
        return;
    };
    let target = match name {
        "payload_synced" => CheckpointBoundary::PayloadSynced,
        "temp_synced" => CheckpointBoundary::TempSynced,
        "renamed" => CheckpointBoundary::Renamed,
        "dir_synced" => CheckpointBoundary::DirSynced,
        _ => return,
    };
    if boundary == CheckpointBoundary::PayloadSynced {
        CHECKPOINTS.fetch_add(1, Ordering::SeqCst);
    }
    if boundary == target && ordinal.parse() == Ok(CHECKPOINTS.load(Ordering::SeqCst)) {
        std::process::exit(86);
    }
}

#[cfg(not(feature = "resume-test-hooks"))]
#[inline(always)]
pub(crate) fn reached(_boundary: CheckpointBoundary) {}
