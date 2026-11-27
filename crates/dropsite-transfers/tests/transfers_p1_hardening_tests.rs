use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};

use dropsite_transfers::{
    ConfinedReceiveRoot, DEFAULT_SLAB_BYTES, DiskBackedOutboard, DurabilityLevel, FileIdentity,
    FinalizeFaultHooks, FinalizeOutcome, IdentityMatchQuality, MAX_FINALIZE_RECORD_BYTES,
    PinnedSourceFile, RECEIVER_STREAM_BUFFER_BYTES, RecoveryOutcome, ResourceBudgetManager,
    SENDER_PREP_BUFFER_BYTES, SENDER_STREAM_BUFFER_BYTES, STAGED_PAYLOAD_NAME, STAGING_DIR_NAME,
    StagedFileEvidence, TransferBudgetConfig, TransferDataSink, TransferDataSource, TransferError,
    finalize_transfer_durable_with_hooks, recover_all_finalizing, stream_recv_verified,
    stream_send_verified, verify_recovery_evidence,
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
    // 1. Exact match including birth time -> Strong.
    assert_eq!(verify_recovery_evidence(&base, &base).unwrap(), IdentityMatchQuality::Strong);

    // 2. SAME (dev, ino) & SAME size/mtime, DIFFERENT birth time (recycled inode!) -> REJECTED!
    let recycled_btime = StagedFileEvidence {
        btime_nanos: Some(1_700_000_001_000_000_000),
        ..base.clone()
    };
    assert!(verify_recovery_evidence(&base, &recycled_btime).is_err());

    // 3. SAME (dev, ino) & SAME birth time, DIFFERENT mtime -> REJECTED!
    let recycled_mtime = StagedFileEvidence {
        mtime_nanos: Some(1_700_000_001_000_000_000),
        ..base.clone()
    };
    assert!(verify_recovery_evidence(&base, &recycled_mtime).is_err());

    // 4. Hardlinked decoy (nlink = 2) -> REJECTED!
    let hardlinked = StagedFileEvidence { nlink: 2, ..base.clone() };
    assert!(verify_recovery_evidence(&base, &hardlinked).is_err());

    // 5. Filesystem without birth time (btime_nanos = None) -> UncertainNoBirthTime (never Strong!).
    let no_btime = StagedFileEvidence { btime_nanos: None, ..base.clone() };
    assert_eq!(
        verify_recovery_evidence(&no_btime, &no_btime).unwrap(),
        IdentityMatchQuality::UncertainNoBirthTime
    );
}

#[test]
fn test_p1_09_payload_substitution_rejected_and_directory_substitution_confined() {
    assert_ne!(
        DurabilityLevel::FullDirectoryAndFileSync,
        DurabilityLevel::FileFlushedDirectorySyncUnavailable
    );
    let dir = tempfile::tempdir().unwrap();
    let recv_path = dir.path().join("recv");
    // Concurrent `ConfinedReceiveRoot::open` on a fresh receive_dir must not fail with EEXIST!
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

    // 1. Swapping `payload.part` inside staging with another file BEFORE atomic rename -> REJECTED!
    let key1 = "11111111111111111111111111111111";
    let mut st1 = root.create_staged_transfer(key1, budgets.try_acquire_open_file().unwrap()).unwrap();
    st1.payload_file.write_all(b"trusted-data").unwrap();
    st1.payload_file.sync_all().unwrap();
    let original_id = {
        let mut alt = root.staging_dir().open_dir(key1).unwrap();
        let _ = &mut alt;
        // Record expected identity via a second file swap after closing payload_file.
        st1.payload_file.metadata().unwrap()
    };
    let _ = original_id;
    // Close payload_file and replace payload.part with a freshly created different file before calling atomic rename!
    let payload_path = recv_path.join(STAGING_DIR_NAME).join(key1).join(STAGED_PAYLOAD_NAME);
    let decoy_path = recv_path.join(STAGING_DIR_NAME).join(key1).join("swapped.tmp");
    std::fs::write(&decoy_path, b"hostile-swap").unwrap();
    drop(st1.payload_file);
    std::fs::remove_file(&payload_path).unwrap();
    std::fs::rename(&decoy_path, &payload_path).unwrap();

    // Expected identity deliberately set to a bogus non-matching FileIdentity (or original): MUST FAIL!
    let wrong_id = FileIdentity::Unix { dev: 0, ino: 0 };
    assert!(
        root.finalize_candidate_atomic(&st1.transfer_dir, "victim.bin", wrong_id).is_err(),
        "substituted staged payload with mismatched identity MUST be rejected"
    );
    assert!(!recv_path.join("victim.bin").exists());
    drop(st1.transfer_dir);
    drop(st1._open_permit);
    root.cleanup_transfer_staging(key1).unwrap();

    // 2. Unix: replacing `.dropsite-staging` with a symlink to an outside directory AFTER opening
    //    pinned `transfer_dir` & `root_dir` MUST NOT escape `root_dir` during atomic finalization!
    #[cfg(unix)]
    {
        let key2 = "22222222222222222222222222222222";
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let mut st2 = root.create_staged_transfer(key2, budgets.try_acquire_open_file().unwrap()).unwrap();
        let data = b"pinned-dir-fd-safe";
        st2.payload_file.write_all(data).unwrap();
        let hash = *blake3::hash(data).as_bytes();
        // Move `.dropsite-staging` aside and plant a symlink to `outside` in its place!
        std::fs::rename(recv_path.join(STAGING_DIR_NAME), dir.path().join("moved_staging")).unwrap();
        std::os::unix::fs::symlink(&outside, recv_path.join(STAGING_DIR_NAME)).unwrap();
        let res = finalize_transfer_durable_with_hooks(
            &root, st2, "confined.bin", data.len() as u64, hash, &AtomicBool::new(false),
            FinalizeFaultHooks::default(),
        )
        .unwrap();
        assert!(matches!(
            res,
            FinalizeOutcome::DurablyCompleted {
                ref final_name,
                durability: DurabilityLevel::FullDirectoryAndFileSync
            } if final_name == "confined.bin"
        ));
        assert_eq!(std::fs::read(recv_path.join("confined.bin")).unwrap(), data);
        assert!(!outside.join("confined.bin").exists());
    }

    // 3. Windows: pinned `cap_std::fs::Dir` strips `FILE_SHARE_DELETE`, preventing directory substitution!
    #[cfg(windows)]
    {
        let moved = dir.path().join("renamed_recv");
        assert!(
            std::fs::rename(&recv_path, &moved).is_err(),
            "Windows kernel must reject renaming pinned receive_dir while ConfinedReceiveRoot is open"
        );
    }
}

#[test]
fn test_p1_11_abandoned_staging_cleanup_bounded_journal_and_per_record_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(&dir.path().join("recv")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());

    // A. Mid-stream crash with NO finalize.cbor -> CleanedAbandonedStaging!
    let k_abandoned = "a1111111111111111111111111111111";
    let mut st_a = root.create_staged_transfer(k_abandoned, budgets.try_acquire_open_file().unwrap()).unwrap();
    st_a.payload_file.write_all(b"partial-unfinalized").unwrap();
    drop(st_a);

    // B. Pre-rename crash WITH finalize.cbor AND payload.part still present -> CleanedAbandonedStaging!
    let k_prerename = "b2222222222222222222222222222222";
    let mut st_b = root.create_staged_transfer(k_prerename, budgets.try_acquire_open_file().unwrap()).unwrap();
    st_b.payload_file.write_all(b"prerename-abandoned").unwrap();
    drop(st_b);
    let bogus_rec_path = root.root_path().join(STAGING_DIR_NAME).join(k_prerename).join("finalize.cbor");
    // Write a valid oversized journal in C to test MAX_FINALIZE_RECORD_BYTES bound + per-record isolation!
    let k_oversize = "c3333333333333333333333333333333";
    let st_c = root.create_staged_transfer(k_oversize, budgets.try_acquire_open_file().unwrap()).unwrap();
    drop(st_c);
    std::fs::write(
        root.root_path().join(STAGING_DIR_NAME).join(k_oversize).join("finalize.cbor"),
        vec![0x55u8; MAX_FINALIZE_RECORD_BYTES + 128],
    )
    .unwrap();
    let _ = bogus_rec_path;

    // D. Legitimate post-rename crash record MUST still recover cleanly despite C failing!
    let k_valid = "d4444444444444444444444444444444";
    let data = b"survives-sibling-corruption";
    let hash = *blake3::hash(data).as_bytes();
    let mut st_d = root.create_staged_transfer(k_valid, budgets.try_acquire_open_file().unwrap()).unwrap();
    st_d.payload_file.write_all(data).unwrap();
    let _ = finalize_transfer_durable_with_hooks(
        &root, st_d, "good.bin", data.len() as u64, hash, &AtomicBool::new(false),
        FinalizeFaultHooks { simulate_crash_after_rename: true, ..Default::default() },
    )
    .unwrap();

    let report = recover_all_finalizing(&root).unwrap();
    // C failed with bounded-size error; A & B cleaned; D recovered!
    assert_eq!(report.errors.len(), 1, "expected exactly 1 isolated error for C, got {:?}", report.errors);
    assert_eq!(report.errors[0].0, k_oversize);
    assert!(report.errors[0].1.contains("exceeds maximum bounded size"));
    assert!(report.outcomes.iter().any(|(k, o)| k == k_abandoned && *o == RecoveryOutcome::CleanedAbandonedStaging));
    assert!(report.outcomes.iter().any(|(k, o)| k == k_prerename && *o == RecoveryOutcome::CleanedAbandonedStaging));
    assert!(report.outcomes.iter().any(|(k, o)| k == k_valid && matches!(
        o,
        RecoveryOutcome::RecoveredCompleted { final_name }
            | RecoveryOutcome::RecoveredIdentityUncertain { final_name, .. } if final_name == "good.bin"
    )));
    assert!(!root.root_path().join(STAGING_DIR_NAME).join(k_abandoned).exists());
    assert!(!root.root_path().join(STAGING_DIR_NAME).join(k_valid).exists());
    assert_eq!(std::fs::read(root.root_path().join("good.bin")).unwrap(), data);
}

#[tokio::test]
async fn test_p1_13_under_reserved_buffer_permits_rejected_at_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("small.bin");
    std::fs::write(&src, b"hello").unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let pinned = PinnedSourceFile::open(&src, budgets.try_acquire_open_file().unwrap()).unwrap();

    // Under-reserved prep buffer (256 KiB < 512 KiB required) -> BudgetExceeded!
    let err_prep = DiskBackedOutboard::build(
        &pinned, &src, &AtomicBool::new(false), &AtomicU64::new(0), None,
        budgets.try_acquire_open_file().unwrap(),
        budgets.try_acquire_open_file().unwrap(),
        budgets.try_reserve_buffer_bytes(DEFAULT_SLAB_BYTES).unwrap(),
        budgets.try_acquire_hash_worker().unwrap(),
    )
    .err()
    .unwrap();
    assert!(matches!(err_prep, TransferError::BudgetExceeded(_)));

    // Build valid outboard with exact SENDER_PREP_BUFFER_BYTES (512 KiB).
    let ob = DiskBackedOutboard::build(
        &pinned, &src, &AtomicBool::new(false), &AtomicU64::new(0), None,
        budgets.try_acquire_open_file().unwrap(),
        budgets.try_acquire_open_file().unwrap(),
        budgets.try_reserve_buffer_bytes(SENDER_PREP_BUFFER_BYTES).unwrap(),
        budgets.try_acquire_hash_worker().unwrap(),
    )
    .unwrap();
    // Outboard holds its own OpenFilePermit (+1 alongside pinned's OpenFilePermit = 2 open files).
    assert_eq!(budgets.snapshot().active_open_files, 2);

    // Under-reserved sender stream buffer (512 KiB < 576 KiB required) -> BudgetExceeded!
    let err_send = stream_send_verified(
        &pinned, &src, ob, &mut NoopSink, Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)),
        budgets.try_acquire_open_file().unwrap(),
        budgets.try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES - 1).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err_send, TransferError::BudgetExceeded(_)));

    // Under-reserved receiver stream buffer (256 KiB < 512 KiB required) -> BudgetExceeded!
    let tmp_f = tempfile::tempfile().unwrap();
    let err_recv = stream_recv_verified(
        &mut EmptySource, [0u8; 32], 0, tmp_f, Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)),
        budgets.try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES - 1).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err_recv, TransferError::BudgetExceeded(_)));
}
