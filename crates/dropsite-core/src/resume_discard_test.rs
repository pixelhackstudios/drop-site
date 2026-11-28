//! Discard outcome reporting (review finding P1-15).

use crate::CoreCommand;
use crate::resume_integration_test::{Interrupted, interrupt, until};

fn stage(interrupted: &Interrupted) -> std::path::PathBuf {
    interrupted
        .bob
        .path()
        .join("receive/.dropsite-staging")
        .join(&interrupted.record.staging_key)
}

/// A discard whose eligibility record cannot be removed is not a discard: the
/// stage would be offered again after a restart. The command must say so,
/// and Core must keep the claim, lock and reservation until a retry succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discard_that_cannot_invalidate_eligibility_is_not_reported_as_discarded() {
    let interrupted = interrupt(false).await;
    let (sender, receiver) = interrupted.restart().await;
    let reserved = receiver.budget_snapshot().reserved_staging_bytes;
    assert!(reserved > 0);
    let record = stage(&interrupted).join("resume.cbor");
    let parked = stage(&interrupted).join("parked.cbor");
    std::fs::rename(&record, &parked).unwrap();
    std::fs::create_dir(&record).unwrap();
    std::fs::write(record.join("obstacle"), b"x").unwrap();

    let id_hex = hex::encode(interrupted.record.commitment.id.0);
    let discarded = receiver
        .send(1, CoreCommand::DiscardResumable { id_hex })
        .await;
    assert!(!discarded.accepted, "{discarded:?}");
    assert!(
        discarded.message.contains("not invalidated"),
        "{discarded:?}"
    );
    let shared = receiver.shared_for_test();
    let remains = until("kept failure", || {
        let pending = shared.failed_discards.try_lock().ok()?;
        (pending.len() == 1).then(|| pending[0].record_remains())
    })
    .await;
    assert!(remains);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, reserved);
    assert!(!receiver.snapshot().staging_cleanup_errors.is_empty());

    std::fs::remove_dir_all(&record).unwrap();
    std::fs::rename(&parked, &record).unwrap();
    crate::resume_lifecycle::sweep_once(&shared).await;
    until("retried discard", || {
        (receiver.budget_snapshot().reserved_staging_bytes == 0).then_some(())
    })
    .await;
    assert!(shared.failed_discards.lock().await.is_empty());
    assert!(!stage(&interrupted).exists());
    sender.shutdown().await;
    receiver.shutdown().await;
}
