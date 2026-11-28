use std::fs;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, MAX_MANIFEST_CHUNK_BYTES, PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    CanonicalManifestEncoder, ConfinedReceiveRoot, DirHandleCache, DurabilityLevel,
    FinalizeOutcome, MAX_FILENAME_BYTES, ResourceBudgetManager, ScannedFolderPlan,
    StreamingManifestDecoder, TransferBudgetConfig, TransferError, ValidatedFileName,
    ValidatedFolderOffer, finalize_folder_durable,
};

fn write_file(path: &std::path::Path, bytes: &[u8]) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

#[test]
fn test_source_folder_scan_canonical_order_empty_dirs_and_budget_release() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("MyFolder");
    fs::create_dir_all(src.join("a/b")).unwrap();
    fs::create_dir_all(src.join("a-c")).unwrap();
    fs::create_dir_all(src.join("empty_dir")).unwrap();
    write_file(&src.join("a/b/deep.txt"), b"deep");
    write_file(&src.join("a-c/dash.txt"), b"dash");
    write_file(&src.join("root.txt"), b"root");

    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);
    let plan = ScannedFolderPlan::scan(&src, budgets.clone(), &cancel).unwrap();

    // Canonical UTF-8 byte order: '-' (0x2D) < '/' (0x2F), so "a", "a-c", "a/b", "empty_dir".
    let dir_strs: Vec<&str> = plan.dirs().iter().map(|d| d.as_str()).collect();
    assert_eq!(dir_strs, vec!["a", "a-c", "a/b", "empty_dir"]);
    let file_strs: Vec<&str> = plan.files().iter().map(|f| f.path.as_str()).collect();
    assert_eq!(file_strs, vec!["a-c/dash.txt", "a/b/deep.txt", "root.txt"]);
    assert_eq!(plan.total_bytes(), 12);
    assert!(plan.accounted_bytes() >= plan.calculated_retained_bytes());
    assert_eq!(budgets.snapshot().active_open_files, 1);

    // Pre-FIN audit succeeds when unchanged and reports exact total audited entries.
    let mut audited = 0u64;
    plan.audit_unchanged(&budgets, &cancel, |n| audited = n)
        .unwrap();
    assert_eq!(audited, (plan.dirs().len() + plan.files().len()) as u64);

    // Cancel immediately aborts scan with zero leaked permits.
    let cancel_now = AtomicBool::new(true);
    let err = ScannedFolderPlan::scan(&src, budgets.clone(), &cancel_now)
        .err()
        .unwrap();
    assert!(matches!(err, TransferError::Cancelled));

    drop(plan);
    assert_eq!(budgets.snapshot().active_open_files, 0);
    assert_eq!(budgets.snapshot().reserved_manifest_memory_bytes, 0);
}

#[test]
fn test_source_folder_scan_rejects_hardlinks_symlinks_fifos_and_case_collisions() {
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);

    // 1. Hardlinked file (nlink > 1) rejected cross-platform.
    let tmp_hl = tempfile::tempdir().unwrap();
    let hl_root = tmp_hl.path().join("HardlinkSrc");
    write_file(&hl_root.join("orig.txt"), b"hello");
    fs::hard_link(hl_root.join("orig.txt"), hl_root.join("alias.txt")).unwrap();
    let res_hl = ScannedFolderPlan::scan(&hl_root, budgets.clone(), &cancel);
    assert!(matches!(
        res_hl,
        Err(TransferError::UnsupportedSourceType(_))
    ));
    assert_eq!(budgets.snapshot().active_open_files, 0);

    // 2. Unix symlink, FIFO, and case-sensitive collision checks.
    #[cfg(unix)]
    {
        let tmp_sym = tempfile::tempdir().unwrap();
        let sym_root = tmp_sym.path().join("SymSrc");
        write_file(&sym_root.join("real.txt"), b"ok");
        std::os::unix::fs::symlink(sym_root.join("real.txt"), sym_root.join("link.txt")).unwrap();
        let res_sym = ScannedFolderPlan::scan(&sym_root, budgets.clone(), &cancel);
        assert!(matches!(
            res_sym,
            Err(TransferError::UnsupportedSourceType(_))
        ));

        // Unix FIFO must be rejected immediately without blocking.
        let tmp_fifo = tempfile::tempdir().unwrap();
        let fifo_root = tmp_fifo.path().join("FifoSrc");
        fs::create_dir_all(&fifo_root).unwrap();
        let fifo_path = fifo_root.join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .unwrap();
        assert!(status.success());
        let res_fifo = ScannedFolderPlan::scan(&fifo_root, budgets.clone(), &cancel);
        assert!(matches!(
            res_fifo,
            Err(TransferError::UnsupportedSourceType(_))
        ));

        // Case-sensitive filesystem collision (README.txt vs Readme.txt).
        #[cfg(target_os = "linux")]
        {
            let tmp_cc = tempfile::tempdir().unwrap();
            let cc_root = tmp_cc.path().join("CaseSrc");
            write_file(&cc_root.join("README.txt"), b"1");
            write_file(&cc_root.join("Readme.txt"), b"2");
            let res_cc = ScannedFolderPlan::scan(&cc_root, budgets.clone(), &cancel);
            assert!(matches!(res_cc, Err(TransferError::InvalidFileName(_))));
        }
    }
    assert_eq!(budgets.snapshot().active_open_files, 0);
    assert_eq!(budgets.snapshot().reserved_manifest_memory_bytes, 0);
}

#[test]
fn test_source_tree_audit_detects_file_mutation_dir_membership_and_ancestor_replacement() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("AuditSrc");
    write_file(&src.join("sub/a.txt"), b"alpha");
    write_file(&src.join("sub/b.txt"), b"bravo");
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);

    // 1. Mutate file size after scan -> audit_unchanged detects SourceMutated.
    let plan = ScannedFolderPlan::scan(&src, budgets.clone(), &cancel).unwrap();
    write_file(&src.join("sub/a.txt"), b"alpha-mutated-longer");
    assert!(matches!(
        plan.audit_unchanged(&budgets, &cancel, |_| {}),
        Err(TransferError::SourceMutated(_))
    ));
    drop(plan);

    // 2. Add unexpected file to subdir -> children_digest detects SourceMutated.
    let plan2 = ScannedFolderPlan::scan(&src, budgets.clone(), &cancel).unwrap();
    write_file(&src.join("sub/extra.txt"), b"intruder");
    assert!(matches!(
        plan2.audit_unchanged(&budgets, &cancel, |_| {}),
        Err(TransferError::SourceMutated(_))
    ));
    drop(plan2);

    // 3. Replace ancestor directory `sub` with a freshly created directory -> identity mismatch.
    let plan3 = ScannedFolderPlan::scan(&src, budgets.clone(), &cancel).unwrap();
    let sub_old = tmp.path().join("sub_old");
    fs::rename(src.join("sub"), &sub_old).unwrap();
    write_file(&src.join("sub/a.txt"), b"alpha-mutated-longer");
    write_file(&src.join("sub/b.txt"), b"bravo");
    write_file(&src.join("sub/extra.txt"), b"intruder");
    let mut cache = DirHandleCache::new();
    assert!(matches!(
        plan3.open_verified_file(0, &mut cache, &budgets),
        Err(TransferError::SourceMutated(_))
    ));
    assert!(matches!(
        plan3.audit_unchanged(&budgets, &cancel, |_| {}),
        Err(TransferError::SourceMutated(_))
    ));
}

#[test]
fn test_16_thread_concurrent_folder_publication_file_collision_and_255_byte_root() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = tmp.path().join("recv");
    let root = Arc::new(ConfinedReceiveRoot::open(&recv_dir).unwrap());
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig {
        max_open_files: 128,
        ..TransferBudgetConfig::default()
    });

    // Existing regular file named "Project" must NOT be clobbered by an incoming folder "Project".
    write_file(&recv_dir.join("Project"), b"existing-file-do-not-clobber");

    // 16 concurrent threads publishing folders all named "Project".
    let mut handles = Vec::new();
    for i in 0..16u32 {
        let root_c = root.clone();
        let budgets_c = budgets.clone();
        handles.push(std::thread::spawn(move || {
            let key = format!("{:032x}", i + 1);
            let cfg = budgets_c.config().clone();
            let root_name = ValidatedFileName::parse("Project").unwrap();
            let dirs = vec![];
            let files = vec![];
            let (m_bytes, m_hash) =
                dropsite_transfers::compute_manifest_digest(&root_name, &dirs, &files, &budgets_c)
                    .unwrap();
            let offer = FolderOffer {
                version: PROTOCOL_VERSION_V2,
                transfer_id: TransferId([i as u8; 16]),
                root_name: "Project".into(),
                file_count: 0,
                dir_count: 0,
                total_bytes: 0,
                manifest_bytes: m_bytes,
                manifest_hash: m_hash,
                chunk_group_log: BAO_CHUNK_GROUP_LOG,
            };
            let val = ValidatedFolderOffer::validate(&[0x11; 32], &offer, &cfg).unwrap();
            let mut dec = StreamingManifestDecoder::new(val, budgets_c.clone()).unwrap();
            let mut enc = CanonicalManifestEncoder::new(
                &root_name,
                &dirs,
                &files,
                budgets_c.clone(),
                MAX_MANIFEST_CHUNK_BYTES,
            )
            .unwrap();
            while let Some(c) = enc.next_chunk().unwrap() {
                dec.push_chunk(c.data()).unwrap();
            }
            let manifest = dec.finish().unwrap();
            let staged = root_c
                .create_staged_folder_transfer(
                    &key,
                    budgets_c.try_acquire_open_file().unwrap(),
                    budgets_c.try_acquire_open_file().unwrap(),
                    budgets_c.try_acquire_open_file().unwrap(),
                )
                .unwrap();
            let cancel = AtomicBool::new(false);
            let out = finalize_folder_durable(
                &root_c,
                staged,
                &manifest,
                [0xAA; 32],
                &[],
                DurabilityLevel::FullDirectoryAndFileSync,
                &budgets_c,
                &cancel,
                |_| {},
            )
            .unwrap();
            match out {
                FinalizeOutcome::DurablyCompleted {
                    final_name,
                    cleanup_error,
                    ..
                } => {
                    assert!(cleanup_error.is_none());
                    final_name
                }
                other => panic!("expected DurablyCompleted, got {other:?}"),
            }
        }));
    }

    let mut names: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), 16);
    assert!(
        !names.contains(&"Project".to_owned()),
        "existing file 'Project' must not be clobbered"
    );
    assert_eq!(
        fs::read(recv_dir.join("Project")).unwrap(),
        b"existing-file-do-not-clobber"
    );

    // Max-255-byte folder name collision produces a valid <= 255-byte suffixed folder name.
    let long_name = "d".repeat(MAX_FILENAME_BYTES);
    fs::create_dir(recv_dir.join(&long_name)).unwrap();
    let (attempt, cand) = root.probe_first_free_dir_candidate(&long_name).unwrap();
    assert_eq!(attempt, 1);
    assert!(cand.len() <= MAX_FILENAME_BYTES);
    assert!(ValidatedFileName::parse(&cand).is_ok());

    // Chained rollback diagnostic (`Sec 4`): duplicate staging_key creation fails cleanly.
    let key = "0000000000000000000000000000cafe";
    let p0 = budgets.try_acquire_open_file().unwrap();
    let p1 = budgets.try_acquire_open_file().unwrap();
    let p2 = budgets.try_acquire_open_file().unwrap();
    let live = root.create_staged_folder_transfer(key, p0, p1, p2).unwrap();
    assert_eq!(budgets.snapshot().active_open_files, 3);
    assert!(
        root.create_staged_folder_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .is_err()
    );
    live.cleanup(&root).unwrap();
    assert_eq!(budgets.snapshot().active_open_files, 0);
}

#[test]
fn test_16_thread_cold_receive_root_open_and_staging_coord_lock_race() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = Arc::new(tmp.path().join("cold-recv"));
    let barrier = Arc::new(std::sync::Barrier::new(16));
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig {
        max_open_files: 128,
        ..TransferBudgetConfig::default()
    });
    let mut handles = Vec::new();
    for i in 0..16u32 {
        let dir = recv_dir.clone();
        let bar = barrier.clone();
        let b = budgets.clone();
        handles.push(std::thread::spawn(move || {
            bar.wait();
            let root = ConfinedReceiveRoot::open(&dir).unwrap();
            let key = format!("{:032x}", i + 0x100);
            let staged = root
                .create_staged_folder_transfer(
                    &key,
                    b.try_acquire_open_file().unwrap(),
                    b.try_acquire_open_file().unwrap(),
                    b.try_acquire_open_file().unwrap(),
                )
                .unwrap();
            staged.cleanup(&root).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(budgets.snapshot().active_open_files, 0);
}
