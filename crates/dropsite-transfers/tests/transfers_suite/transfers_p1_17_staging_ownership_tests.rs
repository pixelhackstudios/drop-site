use std::io::Write;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use dropsite_transfers::{
    ConfinedReceiveRoot, DurabilityLevel, FinalizeOutcome, RecoveryOutcome, ResourceBudgetManager,
    STAGED_PAYLOAD_NAME, STAGING_DIR_NAME, TransferBudgetConfig, TransferError,
    finalize_transfer_durable, recover_all_finalizing,
};

#[test]
fn test_p1_17_concurrent_recovery_during_staging_init_preserves_initializing_transfer() {
    let dir = tempfile::tempdir().unwrap();
    let recv_path = dir.path().join("recv");
    let root = Arc::new(ConfinedReceiveRoot::open(&recv_path).unwrap());
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let key = "1234abcd1234abcd1234abcd1234abcd";

    let (dir_ready_tx, dir_ready_rx) = mpsc::channel();
    let (rec_started_tx, rec_started_rx) = mpsc::channel();

    let rec_root = root.clone();
    let rec_handle = std::thread::spawn(move || {
        dir_ready_rx.recv().unwrap();
        rec_started_tx.send(()).unwrap();
        recover_all_finalizing(&rec_root).unwrap()
    });

    let staged = root
        .create_staged_transfer_with_hook(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            || {
                // Directory `<key>/` is already created & synced on disk, BEFORE `staging.lock` exists.
                dir_ready_tx.send(()).unwrap();
                rec_started_rx.recv().unwrap();
                // Give concurrent recovery ample time to attempt claiming `<key>/` while init pauses.
                std::thread::sleep(Duration::from_millis(120));
            },
        )
        .expect("concurrent recovery during staging init must not break create_staged_transfer");

    let report = rec_handle.join().unwrap();
    assert!(
        report.errors.is_empty(),
        "unexpected recovery errors during init race: {:?}",
        report.errors
    );
    assert!(
        report
            .outcomes
            .iter()
            .any(|(k, o)| k == key && *o == RecoveryOutcome::SkippedLiveTransfer),
        "concurrent recovery must classify initializing transfer as SkippedLiveTransfer, got {:?}",
        report.outcomes
    );
    assert!(
        recv_path
            .join(STAGING_DIR_NAME)
            .join(key)
            .join(STAGED_PAYLOAD_NAME)
            .exists(),
        "initializing transfer payload.part was deleted by concurrent recovery"
    );
    staged.cleanup(&root).unwrap();
    assert!(!recv_path.join(STAGING_DIR_NAME).join(key).exists());
    assert_eq!(budgets.snapshot().active_open_files, 0);
}

#[test]
fn test_p1_17_concurrent_recovery_during_owned_cleanup_has_no_race_errors() {
    let dir = tempfile::tempdir().unwrap();
    let recv_path = dir.path().join("recv");
    let root = Arc::new(ConfinedReceiveRoot::open(&recv_path).unwrap());
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());

    for i in 0..8u32 {
        let key = format!("{:032x}", 0xA000 + i);
        let mut staged = root
            .create_staged_transfer(
                &key,
                budgets.try_acquire_open_file().unwrap(),
                budgets.try_acquire_open_file().unwrap(),
            )
            .unwrap();
        staged
            .payload_file
            .write_all(b"cleanup-race-payload")
            .unwrap();

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let rec_root = root.clone();
        let rec_bar = barrier.clone();
        let rec_handle = std::thread::spawn(move || {
            rec_bar.wait();
            recover_all_finalizing(&rec_root).unwrap()
        });

        barrier.wait();
        staged.cleanup(&root).unwrap();
        let report = rec_handle.join().unwrap();
        assert!(
            report.errors.is_empty(),
            "iteration {i} recovery errors: {:?}",
            report.errors
        );
        for (k, outcome) in &report.outcomes {
            if k == &key {
                assert_eq!(
                    *outcome,
                    RecoveryOutcome::SkippedLiveTransfer,
                    "iteration {i}: recovery must never misclassify owned cleanup as abandoned"
                );
            }
        }
        assert!(!recv_path.join(STAGING_DIR_NAME).join(&key).exists());
    }
    assert_eq!(budgets.snapshot().active_open_files, 0);
}

#[test]
fn test_p1_17_pre_commit_cancel_and_post_commit_surface_staging_cleanup_failures() {
    let dir = tempfile::tempdir().unwrap();
    let recv_path = dir.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_path).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());

    // 1. Pre-commit cancel with blocked staging cleanup MUST return Err (never clean CancelledBeforeCommit).
    let k_cancel = "5678ef015678ef015678ef015678ef01";
    let mut st_cancel = root
        .create_staged_transfer(
            k_cancel,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st_cancel.payload_file.write_all(b"cancel-me").unwrap();
    let blocker_cancel = recv_path
        .join(STAGING_DIR_NAME)
        .join(k_cancel)
        .join("unexpected.extra");
    std::fs::write(&blocker_cancel, b"blocks-rmdir").unwrap();

    let res = finalize_transfer_durable(
        &root,
        st_cancel,
        "never.bin",
        9,
        *blake3::hash(b"cancel-me").as_bytes(),
        &AtomicBool::new(true),
    );
    assert!(
        matches!(&res, Err(TransferError::PreCommitFailure(m)) if m.contains("remove staging dir")),
        "pre-commit cancel must propagate cleanup failure instead of reporting clean cancel, got {res:?}"
    );
    assert_eq!(budgets.snapshot().active_open_files, 0);
    std::fs::remove_file(&blocker_cancel).unwrap();
    root.cleanup_transfer_staging(k_cancel).unwrap();

    // 2. Post-commit completion with blocked staging cleanup preserves committed file AND surfaces cleanup_error!
    let k_done = "6789f0126789f0126789f0126789f012";
    let mut st_done = root
        .create_staged_transfer(
            k_done,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st_done.payload_file.write_all(b"committed-ok").unwrap();
    let blocker_done = recv_path
        .join(STAGING_DIR_NAME)
        .join(k_done)
        .join("unexpected.extra");
    std::fs::write(&blocker_done, b"blocks-rmdir").unwrap();

    let out = finalize_transfer_durable(
        &root,
        st_done,
        "done.bin",
        12,
        *blake3::hash(b"committed-ok").as_bytes(),
        &AtomicBool::new(false),
    )
    .unwrap();
    let expected_dur = if cfg!(windows) {
        DurabilityLevel::FileFlushedDirectorySyncUnavailable
    } else {
        DurabilityLevel::FullDirectoryAndFileSync
    };
    assert!(
        matches!(
            &out,
            FinalizeOutcome::DurablyCompleted {
                final_name,
                durability,
                cleanup_error: Some(err),
            } if final_name == "done.bin" && *durability == expected_dur && err.contains("remove staging dir")
        ),
        "post-commit completion must surface cleanup_error diagnostic, got {out:?}"
    );
    assert_eq!(
        std::fs::read(recv_path.join("done.bin")).unwrap(),
        b"committed-ok"
    );
    assert_eq!(budgets.snapshot().active_open_files, 0);
}

#[test]
fn test_p1_17_persistent_staging_lock_handle_accounted_in_open_file_budget() {
    let dir = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(&dir.path().join("recv")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig {
        max_open_files: 2,
        ..TransferBudgetConfig::default()
    });
    let key = "9999aaaa9999aaaa9999aaaa9999aaaa";

    let staged = root
        .create_staged_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    assert_eq!(
        budgets.snapshot().active_open_files,
        2,
        "StagedTransfer holds two persistent OS file handles (payload.part + staging.lock)"
    );
    assert!(
        budgets.try_acquire_open_file().is_err(),
        "third open file must be rejected while both payload.part and staging.lock are open"
    );

    // Dropping payload handle releases ONLY the payload permit while staging.lock remains open.
    let (payload_file, payload_permit, cleanup_handle) = staged.into_streaming_parts();
    drop(payload_file);
    drop(payload_permit);
    assert_eq!(budgets.snapshot().active_open_files, 1);

    // Owned cleanup closes lock_file and releases the lock permit cleanly.
    cleanup_handle.cleanup(&root).unwrap();
    assert_eq!(budgets.snapshot().active_open_files, 0);
}
