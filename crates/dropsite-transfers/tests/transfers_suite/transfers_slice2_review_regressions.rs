use std::fs;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, FolderTreeRootHasher, MAX_MANIFEST_CHUNK_BYTES,
    PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    BudgetedFolderManifest, CanonicalManifestEncoder, CleanupFaultHooks, ConfinedReceiveRoot,
    DurabilityLevel, FinalizeFaultHooks, FolderFinalizationRecord, ManifestFileEntry,
    RecoveryFaultHooks, RecoveryOutcome, ResourceBudgetManager, STAGING_DIR_NAME,
    ScannedFolderPlan, StagedFolderTransfer, StreamingManifestDecoder, TransferBudgetConfig,
    TransferError, ValidatedFileName, ValidatedFolderOffer, ValidatedRelPath,
    compute_manifest_digest, finalize_folder_durable_with_hooks, recover_post_finalization_crash,
    recover_post_finalization_crash_with_hooks,
};

fn build_and_stage(
    root: &ConfinedReceiveRoot,
    budgets: &ResourceBudgetManager,
    key: &str,
    folder_name: &str,
    rel_file: &str,
    data: &[u8],
) -> (
    StagedFolderTransfer,
    BudgetedFolderManifest,
    [u8; 32],
    Vec<[u8; 32]>,
) {
    let cfg = budgets.config().clone();
    let root_name = ValidatedFileName::parse(folder_name).unwrap();
    let dirs = vec![ValidatedRelPath::parse("sub", cfg.max_folder_depth).unwrap()];
    let file_root = *blake3::hash(data).as_bytes();
    let m_files = vec![ManifestFileEntry {
        path: ValidatedRelPath::parse(rel_file, cfg.max_folder_depth).unwrap(),
        size: data.len() as u64,
    }];
    let (m_bytes, m_hash) = compute_manifest_digest(&root_name, &dirs, &m_files, budgets).unwrap();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x41; 16]),
        root_name: folder_name.into(),
        file_count: 1,
        dir_count: 1,
        total_bytes: data.len() as u64,
        manifest_bytes: m_bytes,
        manifest_hash: m_hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let val = ValidatedFolderOffer::validate(&[0x42; 32], &offer, &cfg).unwrap();
    let mut dec = StreamingManifestDecoder::new(val, budgets.clone()).unwrap();
    let mut enc = CanonicalManifestEncoder::new(
        &root_name,
        &dirs,
        &m_files,
        budgets.clone(),
        MAX_MANIFEST_CHUNK_BYTES,
    )
    .unwrap();
    while let Some(c) = enc.next_chunk().unwrap() {
        dec.push_chunk(c.data()).unwrap();
    }
    let manifest = dec.finish().unwrap();
    let staged = root
        .create_staged_folder_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let cancel = AtomicBool::new(false);
    staged
        .create_manifest_dirs(&manifest, budgets, &cancel, |_| {})
        .unwrap();
    let mut cache = dropsite_transfers::DirHandleCache::new();
    let (mut f, p) = staged
        .create_staged_file_exclusive(&manifest.files()[0].path, &mut cache, budgets)
        .unwrap();
    f.write_all(data).unwrap();
    f.sync_all().unwrap();
    drop((f, p));
    let mut th = FolderTreeRootHasher::new(&m_hash);
    th.push_file_root(&file_root);
    (staged, manifest, th.finalize(), vec![file_root])
}

#[test]
fn test_p1_01_wide_directory_enumeration_enforces_entry_and_memory_budgets() {
    let tmp = tempfile::tempdir().unwrap();
    let wide = tmp.path().join("WideDir");
    fs::create_dir_all(&wide).unwrap();
    for i in 0..1_200u32 {
        fs::write(
            wide.join(format!("entry_with_longer_filename_{i:05}.dat")),
            b"x",
        )
        .unwrap();
    }
    let cancel = AtomicBool::new(false);

    let entry_capped = ResourceBudgetManager::new(TransferBudgetConfig {
        max_folder_entries: 100,
        ..TransferBudgetConfig::default()
    });
    assert!(matches!(
        ScannedFolderPlan::scan(&wide, entry_capped.clone(), &cancel),
        Err(TransferError::BudgetExceeded(_))
    ));
    assert_eq!(entry_capped.snapshot().active_open_files, 0);
    assert_eq!(entry_capped.snapshot().reserved_manifest_memory_bytes, 0);

    let mem_cap = 224 * 1024;
    let mem_capped = ResourceBudgetManager::new(TransferBudgetConfig {
        max_manifest_memory_bytes: mem_cap,
        ..TransferBudgetConfig::default()
    });
    assert!(matches!(
        ScannedFolderPlan::scan(&wide, mem_capped.clone(), &cancel),
        Err(TransferError::BudgetExceeded(_))
    ));
    assert!(mem_capped.peak_manifest_memory_bytes() <= mem_cap);
    assert_eq!(mem_capped.snapshot().active_open_files, 0);
    assert_eq!(mem_capped.snapshot().reserved_manifest_memory_bytes, 0);
}

#[test]
fn test_p1_03_tampered_recovery_manifest_filename_roots_and_journal_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);

    // 1. Rename published file AND rewrite manifest.cbor with matching new name while leaving
    //    finalize.cbor's manifest_hash unchanged -> MUST fail commitment verification!
    let key = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    let (staged, manifest, tree_root, file_roots) = build_and_stage(
        &root,
        &budgets,
        key,
        "CommitCheck",
        "sub/original.txt",
        b"unchanged",
    );
    let _ = finalize_folder_durable_with_hooks(
        &root,
        staged,
        &manifest,
        tree_root,
        &file_roots,
        DurabilityLevel::FullDirectoryAndFileSync,
        &budgets,
        &cancel,
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
        |_| {},
    )
    .unwrap();
    fs::rename(
        recv_dir.join("CommitCheck/sub/original.txt"),
        recv_dir.join("CommitCheck/sub/renammed.txt"),
    )
    .unwrap();
    let man_path = recv_dir
        .join(STAGING_DIR_NAME)
        .join(key)
        .join("manifest.cbor");
    let mut raw = fs::read(&man_path).unwrap();
    let needle = b"original.txt";
    let pos = raw.windows(needle.len()).position(|w| w == needle).unwrap();
    raw[pos..pos + needle.len()].copy_from_slice(b"renammed.txt");
    fs::write(&man_path, &raw).unwrap();
    assert!(recover_post_finalization_crash(&root, key).is_err());

    // 2. Flip 1 bit in trailing file_roots section -> contradicts finalize.cbor tree_root!
    let key2 = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2";
    let (s2, m2, tr2, fr2) =
        build_and_stage(&root, &budgets, key2, "RootCheck", "sub/a.txt", b"payload");
    let _ = finalize_folder_durable_with_hooks(
        &root,
        s2,
        &m2,
        tr2,
        &fr2,
        DurabilityLevel::FullDirectoryAndFileSync,
        &budgets,
        &cancel,
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
        |_| {},
    )
    .unwrap();
    let man2 = recv_dir
        .join(STAGING_DIR_NAME)
        .join(key2)
        .join("manifest.cbor");
    let mut raw2 = fs::read(&man2).unwrap();
    let last = raw2.len() - 1;
    raw2[last] ^= 0x01;
    fs::write(&man2, &raw2).unwrap();
    assert!(recover_post_finalization_crash(&root, key2).is_err());

    // 3. Tamper finalize.cbor attempted_name traversal AND staging_key -> rejected before FS access!
    let key3 = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
    let (s3, m3, tr3, fr3) = build_and_stage(
        &root,
        &budgets,
        key3,
        "JournalCheck",
        "sub/a.txt",
        b"payload",
    );
    let _ = finalize_folder_durable_with_hooks(
        &root,
        s3,
        &m3,
        tr3,
        &fr3,
        DurabilityLevel::FullDirectoryAndFileSync,
        &budgets,
        &cancel,
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
        |_| {},
    )
    .unwrap();
    let fin3 = recv_dir
        .join(STAGING_DIR_NAME)
        .join(key3)
        .join("finalize.cbor");
    let mut rec3: FolderFinalizationRecord =
        ciborium::from_reader(fs::read(&fin3).unwrap().as_slice()).unwrap();
    rec3.attempted_name = "../escape".into();
    let mut enc3 = Vec::new();
    ciborium::into_writer(&rec3, &mut enc3).unwrap();
    fs::write(&fin3, &enc3).unwrap();
    assert!(recover_post_finalization_crash(&root, key3).is_err());
    rec3.attempted_name = "JournalCheck".into();
    rec3.staging_key = "ffffffffffffffffffffffffffffffff".into();
    enc3.clear();
    ciborium::into_writer(&rec3, &mut enc3).unwrap();
    fs::write(&fin3, &enc3).unwrap();
    assert!(recover_post_finalization_crash(&root, key3).is_err());
}

#[test]
fn test_p1_04_pre_commit_abandonment_crash_at_every_cleanup_boundary() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());

    let boundaries = [
        (
            "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
            CleanupFaultHooks {
                crash_after_tree_delete: true,
                ..Default::default()
            },
        ),
        (
            "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2",
            CleanupFaultHooks {
                crash_after_manifest_delete: true,
                ..Default::default()
            },
        ),
        (
            "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3",
            CleanupFaultHooks {
                crash_after_journal_delete: true,
                ..Default::default()
            },
        ),
    ];
    for (idx, (key, cleanup_hooks)) in boundaries.iter().enumerate() {
        let folder_name = format!("AbortCase{idx}");
        let (staged, manifest, tree_root, file_roots) = build_and_stage(
            &root,
            &budgets,
            key,
            &folder_name,
            "sub/f.txt",
            b"cancel-me",
        );
        // Cancel once every directory is synced, so the cancel lands in the
        // pre-rename window where the cleanup crash hooks apply. A timer-based
        // cancel raced slow directory syncs (macOS `F_FULLFSYNC`) and took the
        // earlier, unhooked cancel path.
        let cancel_ref = Arc::new(AtomicBool::new(false));
        let cancel_on_sync = cancel_ref.clone();
        let dirs_to_sync = manifest.dirs().len() as u64 + 1;
        let res = finalize_folder_durable_with_hooks(
            &root,
            staged,
            &manifest,
            tree_root,
            &file_roots,
            DurabilityLevel::FullDirectoryAndFileSync,
            &budgets,
            &cancel_ref,
            FinalizeFaultHooks {
                pre_rename_delay_ms: 150,
                pre_commit_cleanup_hooks: *cleanup_hooks,
                ..Default::default()
            },
            move |synced| {
                if synced == dirs_to_sync {
                    cancel_on_sync.store(true, Ordering::SeqCst);
                }
            },
        );
        assert!(
            res.is_err(),
            "expected simulated cleanup crash for boundary {idx}"
        );
        let expected = if cleanup_hooks.crash_after_journal_delete {
            RecoveryOutcome::CleanedUnjournaledStaging
        } else {
            RecoveryOutcome::CleanedAbandonedStaging
        };
        assert_eq!(
            recover_post_finalization_crash(&root, key).unwrap(),
            expected
        );
        assert!(!recv_dir.join(STAGING_DIR_NAME).join(key).exists());
        assert!(!recv_dir.join(&folder_name).exists());
    }

    // Pre-rename crash leaving Finalizing + payload-tree -> recovery persists AbortingPreCommit,
    // crashes after phase persist, then crashes after tree delete, then after manifest delete,
    // and finally converges cleanly to CleanedAbandonedStaging!
    let key4 = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4";
    let (s4, m4, tr4, fr4) =
        build_and_stage(&root, &budgets, key4, "RecoverAbort", "sub/f.txt", b"data");
    let no_cancel = AtomicBool::new(false);
    assert!(
        finalize_folder_durable_with_hooks(
            &root,
            s4,
            &m4,
            tr4,
            &fr4,
            DurabilityLevel::FullDirectoryAndFileSync,
            &budgets,
            &no_cancel,
            FinalizeFaultHooks {
                simulate_crash_before_rename: true,
                ..Default::default()
            },
            |_| {},
        )
        .is_err()
    );
    assert!(
        recover_post_finalization_crash_with_hooks(
            &root,
            key4,
            RecoveryFaultHooks {
                simulate_crash_after_phase_persist: true,
                ..Default::default()
            },
        )
        .is_err()
    );
    assert!(
        recover_post_finalization_crash_with_hooks(
            &root,
            key4,
            RecoveryFaultHooks {
                cleanup_hooks: CleanupFaultHooks {
                    crash_after_tree_delete: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .is_err()
    );
    assert!(
        recover_post_finalization_crash_with_hooks(
            &root,
            key4,
            RecoveryFaultHooks {
                cleanup_hooks: CleanupFaultHooks {
                    crash_after_manifest_delete: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .is_err()
    );
    assert_eq!(
        recover_post_finalization_crash(&root, key4).unwrap(),
        RecoveryOutcome::CleanedAbandonedStaging
    );
    assert!(!recv_dir.join(STAGING_DIR_NAME).join(key4).exists());
}
