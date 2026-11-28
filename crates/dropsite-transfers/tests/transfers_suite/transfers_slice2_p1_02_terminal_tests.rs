use std::fs;
use std::io::Write;
use std::sync::atomic::AtomicBool;

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, FolderTreeRootHasher, MAX_MANIFEST_CHUNK_BYTES,
    PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    BudgetedFolderManifest, CanonicalManifestEncoder, ConfinedReceiveRoot, DurabilityLevel,
    FinalizationPhase, FinalizationRecord, FinalizeFaultHooks, FolderFinalizationRecord,
    ManifestFileEntry, RecoveryOutcome, ResourceBudgetManager, STAGING_DIR_NAME,
    StagedFolderTransfer, StreamingManifestDecoder, TransferBudgetConfig, TransferError,
    ValidatedFileName, ValidatedFolderOffer, ValidatedRelPath, compute_manifest_digest,
    finalize_folder_durable_with_hooks, finalize_transfer_durable_with_hooks,
    recover_post_finalization_crash, recover_post_finalization_crash_with_budgets,
};

fn build_and_stage(
    root: &ConfinedReceiveRoot,
    budgets: &ResourceBudgetManager,
    key: &str,
    folder_name: &str,
    dirs_raw: &[&str],
    files_raw: &[(&str, &[u8])],
) -> (
    StagedFolderTransfer,
    BudgetedFolderManifest,
    [u8; 32],
    Vec<[u8; 32]>,
) {
    let cfg = budgets.config().clone();
    let root_name = ValidatedFileName::parse(folder_name).unwrap();
    let dirs: Vec<ValidatedRelPath> = dirs_raw
        .iter()
        .map(|d| ValidatedRelPath::parse(d, cfg.max_folder_depth).unwrap())
        .collect();
    let mut m_files = Vec::new();
    let mut file_roots = Vec::new();
    let mut total_bytes = 0u64;
    for (rel, data) in files_raw {
        m_files.push(ManifestFileEntry {
            path: ValidatedRelPath::parse(rel, cfg.max_folder_depth).unwrap(),
            size: data.len() as u64,
        });
        file_roots.push(*blake3::hash(data).as_bytes());
        total_bytes += data.len() as u64;
    }
    let (m_bytes, m_hash) = compute_manifest_digest(&root_name, &dirs, &m_files, budgets).unwrap();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x51; 16]),
        root_name: folder_name.into(),
        file_count: m_files.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes,
        manifest_bytes: m_bytes,
        manifest_hash: m_hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let val = ValidatedFolderOffer::validate(&[0x52; 32], &offer, &cfg).unwrap();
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
    for (idx, (_, data)) in files_raw.iter().enumerate() {
        let (mut f, p) = staged
            .create_staged_file_exclusive(&manifest.files()[idx].path, &mut cache, budgets)
            .unwrap();
        f.write_all(data).unwrap();
        drop((f, p));
    }
    let mut th = FolderTreeRootHasher::new(&m_hash);
    for r in &file_roots {
        th.push_file_root(r);
    }
    (staged, manifest, th.finalize(), file_roots)
}

#[test]
fn test_p1_02_corrupted_folder_terminal_journals_rejected_and_valid_terminal_fast_path() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);

    let key = "d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5";
    let (staged, manifest, tree_root, file_roots) = build_and_stage(
        &root,
        &budgets,
        key,
        "TermCheck",
        &["sub"],
        &[("sub/f.txt", b"payload")],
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
    let stage_dir = recv_dir.join(STAGING_DIR_NAME).join(key);
    let fin_path = stage_dir.join("finalize.cbor");
    let orig: FolderFinalizationRecord =
        ciborium::from_reader(fs::read(&fin_path).unwrap().as_slice()).unwrap();

    let bad_cases: Vec<FolderFinalizationRecord> = vec![
        {
            let mut r = orig.clone();
            r.staging_key = "00000000000000000000000000000000".into();
            r.phase = FinalizationPhase::Completed {
                final_name: "TermCheck".into(),
            };
            r.final_durability = Some(DurabilityLevel::FullDirectoryAndFileSync);
            r
        },
        {
            let mut r = orig.clone();
            r.phase = FinalizationPhase::Completed {
                final_name: "../escape".into(),
            };
            r.final_durability = Some(DurabilityLevel::FullDirectoryAndFileSync);
            r
        },
        {
            let mut r = orig.clone();
            r.phase = FinalizationPhase::Completed {
                final_name: "OtherName".into(),
            };
            r.final_durability = Some(DurabilityLevel::FullDirectoryAndFileSync);
            r
        },
        {
            let mut r = orig.clone();
            r.phase = FinalizationPhase::Completed {
                final_name: "TermCheck".into(),
            };
            r.final_durability = None;
            r
        },
        {
            let mut r = orig.clone();
            r.phase = FinalizationPhase::PublishedContentUncertain {
                final_name: "TermCheck".into(),
                reason: "   ".into(),
            };
            r
        },
        {
            let mut r = orig.clone();
            r.phase = FinalizationPhase::AbortingPreCommit;
            r.final_durability = Some(DurabilityLevel::FullDirectoryAndFileSync);
            r
        },
    ];
    for (idx, bad) in bad_cases.iter().enumerate() {
        let mut enc = Vec::new();
        ciborium::into_writer(bad, &mut enc).unwrap();
        fs::write(&fin_path, &enc).unwrap();
        assert!(
            recover_post_finalization_crash(&root, key).is_err(),
            "corrupted terminal folder case {idx} must fail"
        );
        assert!(
            fin_path.exists(),
            "evidence must remain untouched after rejecting case {idx}"
        );
    }

    // Valid terminal Completed record recovers cleanly WITHOUT requiring manifest.cbor rehashing.
    let _ = fs::remove_file(stage_dir.join("manifest.cbor"));
    let mut valid = orig;
    valid.phase = FinalizationPhase::Completed {
        final_name: "TermCheck".into(),
    };
    valid.final_durability = Some(DurabilityLevel::FullDirectoryAndFileSync);
    let mut enc = Vec::new();
    ciborium::into_writer(&valid, &mut enc).unwrap();
    fs::write(&fin_path, &enc).unwrap();
    assert_eq!(
        recover_post_finalization_crash(&root, key).unwrap(),
        RecoveryOutcome::RecoveredCompleted {
            final_name: "TermCheck".into()
        }
    );
    assert!(!stage_dir.exists());
}

#[test]
fn test_p1_02_corrupted_single_file_terminal_journals_rejected_and_evidence_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);

    let key = "d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6";
    let mut staged = root
        .create_staged_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let payload = b"single-file-terminal-validation";
    staged.payload_file.write_all(payload).unwrap();
    let hash = *blake3::hash(payload).as_bytes();
    let _ = finalize_transfer_durable_with_hooks(
        &root,
        staged,
        "doc.txt",
        payload.len() as u64,
        hash,
        &cancel,
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
    )
    .unwrap();
    let fin_path = recv_dir
        .join(STAGING_DIR_NAME)
        .join(key)
        .join("finalize.cbor");
    let orig: FinalizationRecord =
        ciborium::from_reader(fs::read(&fin_path).unwrap().as_slice()).unwrap();

    let bad_cases = [
        {
            let mut r = orig.clone();
            r.staging_key = "11111111111111111111111111111111".into();
            r.phase = FinalizationPhase::Completed {
                final_name: "doc.txt".into(),
            };
            r
        },
        {
            let mut r = orig.clone();
            r.phase = FinalizationPhase::Completed {
                final_name: "../evil".into(),
            };
            r
        },
        {
            let mut r = orig.clone();
            r.phase = FinalizationPhase::Completed {
                final_name: "other.txt".into(),
            };
            r
        },
        {
            let mut r = orig.clone();
            r.phase = FinalizationPhase::CompletedIdentityUncertain {
                final_name: "doc.txt".into(),
                reason: "".into(),
            };
            r
        },
    ];
    for (idx, bad) in bad_cases.iter().enumerate() {
        let mut enc = Vec::new();
        ciborium::into_writer(bad, &mut enc).unwrap();
        fs::write(&fin_path, &enc).unwrap();
        assert!(
            recover_post_finalization_crash(&root, key).is_err(),
            "bad single-file terminal case {idx} must fail"
        );
        assert!(fin_path.exists());
    }
}

#[test]
fn test_p1_03_recovery_rejects_budget_too_small_for_csr_and_hash_scratch_without_leaks() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let build_budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);

    let key = "d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7";
    let dir_names: Vec<String> = (0..120).map(|i| format!("d_{i:03}")).collect();
    let dir_refs: Vec<&str> = dir_names.iter().map(String::as_str).collect();
    let (staged, manifest, tree_root, file_roots) = build_and_stage(
        &root,
        &build_budgets,
        key,
        "TightBudget",
        &dir_refs,
        &[("d_000/a.bin", b"tight")],
    );
    let _ = finalize_folder_durable_with_hooks(
        &root,
        staged,
        &manifest,
        tree_root,
        &file_roots,
        DurabilityLevel::FullDirectoryAndFileSync,
        &build_budgets,
        &cancel,
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
        |_| {},
    )
    .unwrap();
    drop(manifest);

    // Budget big enough to decode the tiny manifest (~64 KiB + manifest), too small once the
    // 64 KiB STREAM_HASH_BUF_BYTES + 4-array CSR index reservation are added -> must reject cleanly!
    let tight = ResourceBudgetManager::new(TransferBudgetConfig {
        max_manifest_memory_bytes: 96 * 1024,
        ..TransferBudgetConfig::default()
    });
    assert!(matches!(
        recover_post_finalization_crash_with_budgets(&root, key, &tight),
        Err(TransferError::BudgetExceeded(_))
    ));
    assert_eq!(tight.snapshot().reserved_manifest_memory_bytes, 0);
    assert_eq!(tight.snapshot().active_open_files, 0);
}
