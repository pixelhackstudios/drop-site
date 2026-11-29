//! Test-only process exit at receiver checkpoint persistence boundaries.
//!
//! Compiled only with the `resume-test-hooks` feature, which reaches test
//! builds through dev-dependencies. `DROPSITE_TEST_EXIT_AT_CHECKPOINT` names a
//! boundary and the checkpoint ordinal, for example `renamed:2`; the process
//! exits immediately when that checkpoint reaches the boundary. This models an
//! abrupt process termination. It does not model loss of unsynchronized data.
//! `DROPSITE_TEST_CHECKPOINT_LOG` names a file that receives one
//! `<ordinal> <prefix>` line per checkpoint, so tests can expect exact durable
//! prefixes whichever checkpoint trigger fired (owner decision D3).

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
pub(crate) fn reached(boundary: CheckpointBoundary, prefix: u64) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CHECKPOINTS: AtomicU64 = AtomicU64::new(0);
    if boundary == CheckpointBoundary::PayloadSynced {
        let ordinal = CHECKPOINTS.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(log) = std::env::var("DROPSITE_TEST_CHECKPOINT_LOG") {
            use std::io::Write;
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log)
            {
                let _ = writeln!(file, "{ordinal} {prefix}");
                let _ = file.sync_all();
            }
        }
    }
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
    if boundary == target && ordinal.parse() == Ok(CHECKPOINTS.load(Ordering::SeqCst)) {
        std::process::exit(86);
    }
}

#[cfg(not(feature = "resume-test-hooks"))]
#[inline(always)]
pub(crate) fn reached(_boundary: CheckpointBoundary, _prefix: u64) {}
