use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};

use dropsite_transfers::{
    ConfinedReceiveRoot, DEFAULT_SLAB_BYTES, DiskBackedOutboard, DurabilityLevel, FileIdentity,
    FinalizeFaultHooks, FinalizeOutcome, IdentityMatchQuality, MAX_FINALIZE_RECORD_BYTES,
    PinnedSourceFile, RECEIVER_STREAM_BUFFER_BYTES, RecoveryOutcome, ResourceBudgetManager,
    SENDER_PREP_BUFFER_BYTES, SENDER_STREAM_BUFFER_BYTES, STAGED_PAYLOAD_NAME, STAGING_DIR_NAME,
    StagedFileEvidence, TransferBudgetConfig, TransferDataSink, TransferDataSource, TransferError,
    file_evidence_from_handle, finalize_transfer_durable_with_hooks, recover_all_finalizing,
    stream_recv_verified, stream_send_verified, verify_recovery_evidence,
};

struct NoopSink;
impl TransferDataSink for NoopSink {
    async fn write_all(&mut self, _buf: &[u8]) -> Result<(), TransferError> {
        Ok(())
    }
    fn finish(&mut self) -> Result<(), TransferError> {
        Ok(())
    }
}

struct EmptySource;
impl TransferDataSource for EmptySource {
    async fn read(&mut self, _buf: &mut [u8]) -> Result<Option<usize>, TransferError> {
        Ok(None)
    }
}

#[test]
fn test_p1_08_recycled_inode_btime_mtime_nlink_and_uncertain_recovery() {
    let base = StagedFileEvidence {
        identity: FileIdentity::Unix { dev: 7, ino: 4242 },
        size: 1024,
        nlink: 1,
        mtime_nanos: Some(1_700_000_000_000_000_000),
        btime_nanos: Some(1_700_000_000_000_000_000),
    };
    assert_eq!(
        verify_recovery_evidence(&base, &base).unwrap(),
        IdentityMatchQuality::Strong
    );
    assert!(
        verify_recovery_evidence(
            &base,
            &StagedFileEvidence {
                btime_nanos: Some(1_700_000_001_000_000_000),
                ..base.clone()
            }
        )
        .is_err()
    );
    assert!(
        verify_recovery_evidence(
            &base,
            &StagedFileEvidence {
                mtime_nanos: Some(1_700_000_001_000_000_000),
                ..base.clone()
            }
        )
        .is_err()
    );
    assert!(
        verify_recovery_evidence(
            &base,
            &StagedFileEvidence {
                nlink: 2,
                ..base.clone()
            }
        )
        .is_err()
    );
    let no_btime = StagedFileEvidence {
        btime_nanos: None,
        ..base
    };
    assert_eq!(
        verify_recovery_evidence(&no_btime, &no_btime).unwrap(),
        IdentityMatchQuality::UncertainNoBirthTime
    );
}

#[test]
fn test_p1_09_payload_substitution_with_real_evidence_and_directory_confinement() {
    assert_ne!(
        DurabilityLevel::FullDirectoryAndFileSync,
        DurabilityLevel::FileFlushedDirectorySyncUnavailable
    );
    let dir = tempfile::tempdir().unwrap();
    let recv_path = dir.path().join("recv");
    // Concurrent `ConfinedReceiveRoot::open` on a fresh receive_dir must not fail with EEXIST.
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let (p, b) = (recv_path.clone(), barrier.clone());
            std::thread::spawn(move || {
                b.wait();
                ConfinedReceiveRoot::open(&p).unwrap();
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let root = ConfinedReceiveRoot::open(&recv_path).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());

    // 1. Capture REAL original OS file evidence (portable across Linux/macOS/Windows!), then
    //    substitute payload.part with a freshly created different file -> MUST be rejected!
    let key1 = "11111111111111111111111111111111";
    let mut st1 = root
        .create_staged_transfer(
            key1,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st1.payload_file
        .write_all(b"trusted-verified-data")
        .unwrap();
    st1.payload_file.sync_all().unwrap();
    let original_evidence = file_evidence_from_handle(&st1.payload_file).unwrap();

    // Create decoy file FIRST while original file still exists so the OS cannot recycle original's inode/index!
    let payload_path = recv_path
        .join(STAGING_DIR_NAME)
        .join(key1)
        .join(STAGED_PAYLOAD_NAME);
    let decoy_path = recv_path
        .join(STAGING_DIR_NAME)
        .join(key1)
        .join("swapped.tmp");
    std::fs::write(&decoy_path, b"hostile-substituted-payload").unwrap();
    drop(st1.payload_file);
    std::fs::remove_file(&payload_path).unwrap();
    std::fs::rename(&decoy_path, &payload_path).unwrap();

    assert!(
        root.finalize_candidate_atomic(&st1.transfer_dir, "victim.bin", original_evidence.identity)
            .is_err(),
        "substituted staged payload rejected against real original FileIdentity"
    );
    assert!(!recv_path.join("victim.bin").exists());
    drop(st1.lock_file);
    drop(st1.transfer_dir);
    drop(st1._open_permit);
    drop(st1._lock_permit);
    root.cleanup_transfer_staging(key1).unwrap();

    // 2. Unix: symlink-swapping `.dropsite-staging` after pinning `transfer_dir`/`root_dir` stays confined.
    #[cfg(unix)]
    {
        let key2 = "22222222222222222222222222222222";
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let mut st2 = root
            .create_staged_transfer(
                key2,
                budgets.try_acquire_open_file().unwrap(),
                budgets.try_acquire_open_file().unwrap(),
            )
            .unwrap();
        let data = b"pinned-dir-fd-safe";
        st2.payload_file.write_all(data).unwrap();
        let hash = *blake3::hash(data).as_bytes();
        std::fs::rename(
            recv_path.join(STAGING_DIR_NAME),
            dir.path().join("moved_staging"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, recv_path.join(STAGING_DIR_NAME)).unwrap();
        let res = finalize_transfer_durable_with_hooks(
            &root,
            st2,
            "confined.bin",
            data.len() as u64,
            hash,
            &AtomicBool::new(false),
            FinalizeFaultHooks::default(),
        )
        .unwrap();
        assert_eq!(
            res,
            FinalizeOutcome::DurablyCompleted {
                final_name: "confined.bin".into(),
                durability: DurabilityLevel::FullDirectoryAndFileSync,
                cleanup_error: None,
            }
        );
        assert_eq!(std::fs::read(recv_path.join("confined.bin")).unwrap(), data);
        assert!(!outside.join("confined.bin").exists());
    }

    // 3. Windows: pinned `cap_std::fs::Dir` strips `FILE_SHARE_DELETE`, blocking directory substitution.
    #[cfg(windows)]
    {
        let moved = dir.path().join("renamed_recv");
        assert!(std::fs::rename(&recv_path, &moved).is_err());
    }
}

#[test]
fn test_p1_14_post_rename_verify_failure_preserves_committed_file_and_journal() {
    let dir = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(&dir.path().join("recv")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let key = "e5555555555555555555555555555555";
    let data = b"committed-before-verify-error";
    let hash = *blake3::hash(data).as_bytes();
    let mut st = root
        .create_staged_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st.payload_file.write_all(data).unwrap();

    // Fault-inject post-rename verification failure: MUST return FinalizedDurabilityUncertain (NEVER Err),
    // preserve the committed file, AND preserve finalize.cbor for startup recovery!
    let out = finalize_transfer_durable_with_hooks(
        &root,
        st,
        "verified.bin",
        data.len() as u64,
        hash,
        &AtomicBool::new(false),
        FinalizeFaultHooks {
            simulate_post_rename_verify_failure: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        matches!(out, FinalizeOutcome::FinalizedDurabilityUncertain { ref final_name, .. } if final_name == "verified.bin"),
        "got {out:?}"
    );
    assert_eq!(
        std::fs::read(root.root_path().join("verified.bin")).unwrap(),
        data
    );
    assert!(
        root.root_path()
            .join(STAGING_DIR_NAME)
            .join(key)
            .join("finalize.cbor")
            .exists()
    );

    // Subsequent startup recovery verifies and cleans up the preserved journal cleanly!
    let report = recover_all_finalizing(&root).unwrap();
    assert!(
        report.errors.is_empty(),
        "unexpected errors: {:?}",
        report.errors
    );
    assert!(report.outcomes.iter().any(|(k, o)| k == key && matches!(
        o,
        RecoveryOutcome::RecoveredCompleted { final_name }
            | RecoveryOutcome::RecoveredIdentityUncertain { final_name, .. } if final_name == "verified.bin"
    )));
    assert!(!root.root_path().join(STAGING_DIR_NAME).join(key).exists());
}

#[test]
fn test_p1_11_and_p1_17_recovery_liveness_lock_cleanup_errors_and_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(&dir.path().join("recv")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());

    // A. Live transfer holding kernel `staging.lock` MUST be skipped untouched (`P1-17`)!
    let k_live = "01010101010101010101010101010101";
    let mut st_live = root
        .create_staged_transfer(
            k_live,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st_live
        .payload_file
        .write_all(b"live-in-progress-bytes")
        .unwrap();

    // B. Abandoned pre-commit staging (dropped -> lock released, no finalize.cbor) -> CleanedAbandonedStaging!
    let k_abandoned = "a1111111111111111111111111111111";
    let mut st_a = root
        .create_staged_transfer(
            k_abandoned,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st_a.payload_file.write_all(b"partial-unfinalized").unwrap();
    drop(st_a);

    // C. Cleanup failure propagation (`P1-17`): unexpected extra file prevents remove_dir -> MUST error!
    let k_dirty = "b2222222222222222222222222222222";
    let st_b = root
        .create_staged_transfer(
            k_dirty,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    drop(st_b);
    std::fs::write(
        root.root_path()
            .join(STAGING_DIR_NAME)
            .join(k_dirty)
            .join("unexpected.extra"),
        b"x",
    )
    .unwrap();

    // D. Oversized corrupt finalize.cbor (> 8 KiB) isolated as per-record error!
    let k_oversize = "c3333333333333333333333333333333";
    let st_c = root
        .create_staged_transfer(
            k_oversize,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    drop(st_c);
    std::fs::write(
        root.root_path()
            .join(STAGING_DIR_NAME)
            .join(k_oversize)
            .join("finalize.cbor"),
        vec![0x55u8; MAX_FINALIZE_RECORD_BYTES + 128],
    )
    .unwrap();

    // E. Legitimate post-rename crash record MUST still recover cleanly despite C & D failing!
    let k_valid = "d4444444444444444444444444444444";
    let data = b"survives-sibling-corruption";
    let hash = *blake3::hash(data).as_bytes();
    let mut st_d = root
        .create_staged_transfer(
            k_valid,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st_d.payload_file.write_all(data).unwrap();
    let _ = finalize_transfer_durable_with_hooks(
        &root,
        st_d,
        "good.bin",
        data.len() as u64,
        hash,
        &AtomicBool::new(false),
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
    )
    .unwrap();

    let report = recover_all_finalizing(&root).unwrap();
    assert_eq!(
        report.errors.len(),
        2,
        "expected isolated errors for C (cleanup fail) & D (oversize), got {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|(k, m)| k == k_oversize && m.contains("exceeds maximum bounded size"))
    );
    assert!(
        report
            .errors
            .iter()
            .any(|(k, m)| k == k_dirty && m.contains("remove staging dir"))
    );
    assert!(
        report
            .outcomes
            .iter()
            .any(|(k, o)| k == k_live && *o == RecoveryOutcome::SkippedLiveTransfer)
    );
    assert!(
        report
            .outcomes
            .iter()
            .any(|(k, o)| k == k_abandoned && *o == RecoveryOutcome::CleanedAbandonedStaging)
    );
    assert!(report.outcomes.iter().any(|(k, o)| k == k_valid && matches!(
        o,
        RecoveryOutcome::RecoveredCompleted { final_name }
            | RecoveryOutcome::RecoveredIdentityUncertain { final_name, .. } if final_name == "good.bin"
    )));
    // Live transfer's payload.part is completely intact!
    assert!(
        root.root_path()
            .join(STAGING_DIR_NAME)
            .join(k_live)
            .join(STAGED_PAYLOAD_NAME)
            .exists()
    );
    assert!(
        !root
            .root_path()
            .join(STAGING_DIR_NAME)
            .join(k_abandoned)
            .exists()
    );
    assert!(
        !root
            .root_path()
            .join(STAGING_DIR_NAME)
            .join(k_valid)
            .exists()
    );
    assert_eq!(
        std::fs::read(root.root_path().join("good.bin")).unwrap(),
        data
    );
    drop(st_live);
}

#[tokio::test]
async fn test_p1_13_under_reserved_buffer_permits_rejected_at_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("small.bin");
    std::fs::write(&src, b"hello").unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let pinned = PinnedSourceFile::open(&src, budgets.try_acquire_open_file().unwrap()).unwrap();

    let err_prep = DiskBackedOutboard::build(
        &pinned,
        &src,
        &AtomicBool::new(false),
        &AtomicU64::new(0),
        None,
        budgets.try_acquire_open_file().unwrap(),
        budgets.try_acquire_open_file().unwrap(),
        budgets
            .try_reserve_buffer_bytes(DEFAULT_SLAB_BYTES)
            .unwrap(),
        budgets.try_acquire_hash_worker().unwrap(),
    )
    .err()
    .unwrap();
    assert!(matches!(err_prep, TransferError::BudgetExceeded(_)));

    let ob = DiskBackedOutboard::build(
        &pinned,
        &src,
        &AtomicBool::new(false),
        &AtomicU64::new(0),
        None,
        budgets.try_acquire_open_file().unwrap(),
        budgets.try_acquire_open_file().unwrap(),
        budgets
            .try_reserve_buffer_bytes(SENDER_PREP_BUFFER_BYTES)
            .unwrap(),
        budgets.try_acquire_hash_worker().unwrap(),
    )
    .unwrap();
    assert_eq!(budgets.snapshot().active_open_files, 2);

    let err_send = stream_send_verified(
        &pinned,
        &src,
        ob,
        &mut NoopSink,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
        budgets.try_acquire_open_file().unwrap(),
        budgets
            .try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES - 1)
            .unwrap(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err_send, TransferError::BudgetExceeded(_)));

    let tmp_f = tempfile::tempfile().unwrap();
    let err_recv = stream_recv_verified(
        &mut EmptySource,
        [0u8; 32],
        0,
        tmp_f,
        budgets.try_acquire_open_file().unwrap(),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
        budgets
            .try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES - 1)
            .unwrap(),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err_recv, TransferError::BudgetExceeded(_)));
}
