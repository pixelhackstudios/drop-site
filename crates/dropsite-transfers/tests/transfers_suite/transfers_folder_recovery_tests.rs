use std::fs;
use std::sync::atomic::AtomicBool;

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, FolderTreeRootHasher, MAX_MANIFEST_CHUNK_BYTES,
    PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    BudgetedFolderManifest, CanonicalManifestEncoder, ConfinedReceiveRoot, DurabilityLevel,
    FinalizeFaultHooks, FinalizeOutcome, FolderFinalizationRecord, ManifestFileEntry,
    RecoveryFaultHooks, RecoveryOutcome, ResourceBudgetManager, STAGING_DIR_NAME,
    StreamingManifestDecoder, TransferBudgetConfig, ValidatedFileName, ValidatedFolderOffer,
    ValidatedRelPath, compute_manifest_digest, finalize_folder_durable_with_hooks,
    recover_all_finalizing, recover_post_finalization_crash,
    recover_post_finalization_crash_with_hooks,
};

pub(super) fn stage_verified_folder(
    root: &ConfinedReceiveRoot,
    budgets: &ResourceBudgetManager,
    key: &str,
    folder_name: &str,
    files: &[(&str, &[u8])],
) -> (
    dropsite_transfers::StagedFolderTransfer,
    BudgetedFolderManifest,
    [u8; 32],
    Vec<[u8; 32]>,
) {
    let cfg = budgets.config().clone();
    let root_name = ValidatedFileName::parse(folder_name).unwrap();
    let dirs = vec![ValidatedRelPath::parse("sub", cfg.max_folder_depth).unwrap()];
    let mut m_files = Vec::new();
    let mut file_roots = Vec::new();
    for (p, data) in files {
        m_files.push(ManifestFileEntry {
            path: ValidatedRelPath::parse(p, cfg.max_folder_depth).unwrap(),
            size: data.len() as u64,
        });
        file_roots.push(*blake3::hash(data).as_bytes());
    }
    let (m_bytes, m_hash) = compute_manifest_digest(&root_name, &dirs, &m_files, budgets).unwrap();
    let total_bytes: u64 = files.iter().map(|(_, d)| d.len() as u64).sum();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x22; 16]),
        root_name: folder_name.into(),
        file_count: files.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes,
        manifest_bytes: m_bytes,
        manifest_hash: m_hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let val = ValidatedFolderOffer::validate(&[0x33; 32], &offer, &cfg).unwrap();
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
    for (entry, (_, data)) in manifest.files().iter().zip(files.iter()) {
        let (mut f, permit) = staged
            .create_staged_file_exclusive(&entry.path, &mut cache, budgets)
            .unwrap();
        use std::io::Write;
        f.write_all(data).unwrap();
        f.sync_all().unwrap();
        drop(f);
        drop(permit);
    }
    let mut th = FolderTreeRootHasher::new(&m_hash);
    for r in &file_roots {
        th.push_file_root(r);
    }
    (staged, manifest, th.finalize(), file_roots)
}

#[test]
fn test_folder_crash_recovery_pre_rename_post_rename_and_live_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);

    // 1. Staging without a journal has no evidence of which side of commit it came from.
    let key_pre = "11111111111111111111111111111111";
    let (staged_pre, _man_pre, _, _) = stage_verified_folder(
        &root,
        &budgets,
        key_pre,
        "Abandoned",
        &[("sub/a.txt", b"abandoned")],
    );
    drop(staged_pre); // Drop without cleanup to simulate pre-rename crash.
    assert_eq!(
        recover_post_finalization_crash(&root, key_pre).unwrap(),
        RecoveryOutcome::CleanedUnjournaledStaging
    );
    assert!(!recv_dir.join(STAGING_DIR_NAME).join(key_pre).exists());

    // 2. Post-rename crash -> RecoveredCompleted (or RecoveredIdentityUncertain on no-btime FS).
    let key_post = "22222222222222222222222222222222";
    let (staged_post, man_post, tree_root, file_roots) = stage_verified_folder(
        &root,
        &budgets,
        key_post,
        "Recovered",
        &[("sub/a.txt", b"hello-world")],
    );
    let fin = finalize_folder_durable_with_hooks(
        &root,
        staged_post,
        &man_post,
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
    assert!(matches!(
        fin,
        FinalizeOutcome::FinalizedDurabilityUncertain { .. }
    ));
    let rec = recover_post_finalization_crash(&root, key_post).unwrap();
    assert!(matches!(
        rec,
        RecoveryOutcome::RecoveredCompleted { ref final_name }
            | RecoveryOutcome::RecoveredIdentityUncertain { ref final_name, .. }
            if final_name == "Recovered"
    ));
    assert_eq!(
        fs::read(recv_dir.join("Recovered/sub/a.txt")).unwrap(),
        b"hello-world"
    );
    assert!(!recv_dir.join(STAGING_DIR_NAME).join(key_post).exists());

    // 3. Live locked sibling staging dir -> SkippedLiveTransfer untouched.
    let key_live = "33333333333333333333333333333333";
    let (live, _man_live, _, _) = stage_verified_folder(
        &root,
        &budgets,
        key_live,
        "LiveDir",
        &[("sub/x.txt", b"live")],
    );
    assert_eq!(
        recover_post_finalization_crash(&root, key_live).unwrap(),
        RecoveryOutcome::SkippedLiveTransfer
    );
    live.cleanup(&root).unwrap();
}

#[test]
fn folder_pre_rename_journal_records_conservative_durability() {
    let tmp = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(tmp.path()).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let key = "99999999999999999999999999999999";
    let (staged, manifest, tree_root, file_roots) =
        stage_verified_folder(&root, &budgets, key, "Staged", &[("sub/a.txt", b"data")]);
    let err = finalize_folder_durable_with_hooks(
        &root,
        staged,
        &manifest,
        tree_root,
        &file_roots,
        DurabilityLevel::FullDirectoryAndFileSync,
        &budgets,
        &AtomicBool::new(false),
        FinalizeFaultHooks {
            simulate_crash_before_rename: true,
            ..Default::default()
        },
        |_| {},
    )
    .unwrap_err();
    assert!(err.to_string().contains("before atomic rename"));
    let journal = tmp
        .path()
        .join(STAGING_DIR_NAME)
        .join(key)
        .join("finalize.cbor");
    let record: FolderFinalizationRecord =
        ciborium::from_reader(fs::File::open(journal).unwrap()).unwrap();
    assert_eq!(
        record.pre_rename_durability,
        DurabilityLevel::FileFlushedDirectorySyncUnavailable
    );
    assert_eq!(record.final_durability, None);
    assert_eq!(
        recover_post_finalization_crash(&root, key).unwrap(),
        RecoveryOutcome::CleanedAbandonedStaging
    );
    assert!(!tmp.path().join("Staged").exists());
}

#[test]
fn folder_terminal_journal_crash_and_later_journal_deletion_preserve_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(tmp.path()).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let key = "edededededededededededededededed";
    let (staged, manifest, tree_root, file_roots) =
        stage_verified_folder(&root, &budgets, key, "Published", &[("sub/a.txt", b"data")]);
    let weak = DurabilityLevel::FileFlushedDirectorySyncUnavailable;
    let outcome = finalize_folder_durable_with_hooks(
        &root,
        staged,
        &manifest,
        tree_root,
        &file_roots,
        DurabilityLevel::FullDirectoryAndFileSync,
        &budgets,
        &AtomicBool::new(false),
        FinalizeFaultHooks {
            simulate_journal_dir_sync_durability: Some(weak),
            simulate_crash_after_completed_journal_replace: true,
            ..Default::default()
        },
        |_| {},
    )
    .unwrap();
    assert!(matches!(
        outcome,
        FinalizeOutcome::FinalizedDurabilityUncertain { ref final_name, ref reason }
            if final_name == "Published" && reason.contains("after journal replacement")
    ));
    let staging = tmp.path().join(STAGING_DIR_NAME).join(key);
    let journal = staging.join("finalize.cbor");
    let record: FolderFinalizationRecord =
        ciborium::from_reader(fs::File::open(&journal).unwrap()).unwrap();
    assert_eq!(record.final_durability, Some(weak));
    assert_eq!(record.pre_rename_durability, weak);

    let err = recover_post_finalization_crash_with_hooks(
        &root,
        key,
        RecoveryFaultHooks {
            cleanup_hooks: dropsite_transfers::CleanupFaultHooks {
                crash_after_journal_delete: true,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("after finalize.cbor delete"));
    assert!(staging.is_dir());
    assert!(!journal.exists());
    assert_eq!(
        recover_post_finalization_crash(&root, key).unwrap(),
        RecoveryOutcome::CleanedUnjournaledStaging
    );
    assert!(!staging.exists());
    assert_eq!(
        fs::read(tmp.path().join("Published/sub/a.txt")).unwrap(),
        b"data"
    );
}

#[test]
fn test_p1_10_persistent_uncertainty_survives_second_crash_and_isolates_corrupt_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);

    // 1. Strip `btime_nanos` from finalize.cbor -> first recovery persists CompletedIdentityUncertain
    //    and simulates a SECOND crash before cleanup -> second recovery MUST NOT upgrade to Completed!
    let key_nb = "44444444444444444444444444444444";
    let (staged_nb, man_nb, tr_nb, fr_nb) = stage_verified_folder(
        &root,
        &budgets,
        key_nb,
        "NoBtimeDir",
        &[("sub/f.txt", b"payload")],
    );
    let _ = finalize_folder_durable_with_hooks(
        &root,
        staged_nb,
        &man_nb,
        tr_nb,
        &fr_nb,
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
    let fin_path = recv_dir
        .join(STAGING_DIR_NAME)
        .join(key_nb)
        .join("finalize.cbor");
    let mut rec: FolderFinalizationRecord =
        ciborium::from_reader(fs::read(&fin_path).unwrap().as_slice()).unwrap();
    rec.staged_evidence.btime_nanos = None;
    let mut buf = Vec::new();
    ciborium::into_writer(&rec, &mut buf).unwrap();
    fs::write(&fin_path, &buf).unwrap();

    // First recovery crashes right AFTER persisting CompletedIdentityUncertain.
    let err_second_crash = recover_post_finalization_crash_with_hooks(
        &root,
        key_nb,
        RecoveryFaultHooks {
            simulate_crash_after_phase_persist: true,
            ..Default::default()
        },
    );
    let persisted: FolderFinalizationRecord =
        ciborium::from_reader(fs::File::open(&fin_path).unwrap()).unwrap();

    // Second recovery after crash MUST still report RecoveredIdentityUncertain (never Completed!).
    let outcome_after_2nd = recover_post_finalization_crash(&root, key_nb).unwrap();
    assert!(
        matches!(&err_second_crash, Err(dropsite_transfers::TransferError::Io(message))
            if message == "simulated second crash after persisting recovery phase"),
        "first recovery: {err_second_crash:?}, persisted phase: {:?}, second recovery: {outcome_after_2nd:?}",
        persisted.phase
    );
    assert!(
        matches!(
            &persisted.phase,
            dropsite_transfers::FinalizationPhase::CompletedIdentityUncertain { final_name, .. }
                if final_name == "NoBtimeDir"
        ),
        "persisted phase: {:?}",
        persisted.phase
    );
    assert!(matches!(
        outcome_after_2nd,
        RecoveryOutcome::RecoveredIdentityUncertain { ref final_name, .. } if final_name == "NoBtimeDir"
    ));

    // 2. Diverged published tree (root identity matches, file modified after rename):
    //    persists PublishedContentUncertain, preserves destination untouched, survives second crash!
    let key_div = "55555555555555555555555555555555";
    let (staged_div, man_div, tr_div, fr_div) = stage_verified_folder(
        &root,
        &budgets,
        key_div,
        "DivergedDir",
        &[("sub/f.txt", b"original")],
    );
    let _ = finalize_folder_durable_with_hooks(
        &root,
        staged_div,
        &man_div,
        tr_div,
        &fr_div,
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
    fs::write(
        recv_dir.join("DivergedDir/sub/f.txt"),
        b"user-edited-after-publish",
    )
    .unwrap();
    let _ = recover_post_finalization_crash_with_hooks(
        &root,
        key_div,
        RecoveryFaultHooks {
            simulate_crash_after_phase_persist: true,
            ..Default::default()
        },
    );
    let outcome_div = recover_post_finalization_crash(&root, key_div).unwrap();
    assert!(matches!(
        outcome_div,
        RecoveryOutcome::RecoveredContentUncertain { ref final_name, .. } if final_name == "DivergedDir"
    ));
    // Destination MUST be preserved untouched!
    assert_eq!(
        fs::read(recv_dir.join("DivergedDir/sub/f.txt")).unwrap(),
        b"user-edited-after-publish"
    );

    // 3. Unrelated decoy directory (different identity) + corrupt finalize.cbor -> isolated errors.
    let key_decoy = "66666666666666666666666666666666";
    let (staged_dec, man_dec, tr_dec, fr_dec) = stage_verified_folder(
        &root,
        &budgets,
        key_decoy,
        "DecoyDir",
        &[("sub/f.txt", b"real")],
    );
    let _ = finalize_folder_durable_with_hooks(
        &root,
        staged_dec,
        &man_dec,
        tr_dec,
        &fr_dec,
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
    fs::remove_dir_all(recv_dir.join("DecoyDir")).unwrap();
    fs::create_dir_all(recv_dir.join("DecoyDir/sub")).unwrap();
    fs::write(recv_dir.join("DecoyDir/sub/f.txt"), b"real").unwrap();

    let key_corrupt = "77777777777777777777777777777777";
    fs::create_dir_all(recv_dir.join(STAGING_DIR_NAME).join(key_corrupt)).unwrap();
    fs::write(
        recv_dir
            .join(STAGING_DIR_NAME)
            .join(key_corrupt)
            .join("finalize.cbor"),
        b"\xff\xff",
    )
    .unwrap();

    let report = recover_all_finalizing(&root).unwrap();
    assert!(report.errors.iter().any(|(k, _)| k == key_decoy));
    assert!(report.errors.iter().any(|(k, _)| k == key_corrupt));
    // Decoy destination preserved untouched!
    assert_eq!(
        fs::read(recv_dir.join("DecoyDir/sub/f.txt")).unwrap(),
        b"real"
    );
}
