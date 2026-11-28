use std::fs;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, FolderTreeRootHasher, MAX_MANIFEST_CHUNK_BYTES,
    PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    CanonicalManifestEncoder, ConfinedReceiveRoot, DEFAULT_EMERGENCY_CLEANUP_HANDLE_ALLOWANCE,
    DurabilityLevel, FinalizeFaultHooks, ManifestFileEntry, PERSISTENT_RECEIVE_ROOT_HANDLES,
    RecoveryOutcome, ResourceBudgetManager, STAGING_DIR_NAME, StreamingManifestDecoder,
    TransferBudgetConfig, ValidatedFileName, ValidatedFolderOffer, ValidatedRelPath,
    compute_manifest_digest, finalize_folder_durable_with_hooks,
    recover_post_finalization_crash_with_budgets,
};

#[cfg(target_os = "linux")]
fn count_open_fds() -> Option<usize> {
    fs::read_dir("/proc/self/fd").ok().map(|rd| rd.count())
}

#[cfg(not(target_os = "linux"))]
fn count_open_fds() -> Option<usize> {
    None
}

fn populate_deep_tree(root: &std::path::Path, depth: usize, files_per_level: usize) {
    let mut cur = root.to_path_buf();
    for _ in 0..depth {
        cur = cur.join("d");
        fs::create_dir_all(&cur).unwrap();
        for f in 0..files_per_level {
            fs::write(cur.join(format!("f{f}")), b"deep").unwrap();
        }
    }
}

fn stage_post_rename_crash_folder(
    root: &ConfinedReceiveRoot,
    budgets: &ResourceBudgetManager,
    key: &str,
    folder_name: &str,
) {
    let cfg = budgets.config().clone();
    let root_name = ValidatedFileName::parse(folder_name).unwrap();
    let dirs: Vec<ValidatedRelPath> = (0..12)
        .map(|d| ValidatedRelPath::parse(&format!("d_{d:02}"), cfg.max_folder_depth).unwrap())
        .collect();
    let mut files: Vec<ManifestFileEntry> = Vec::with_capacity(24);
    for d in 0..12 {
        for f in 0..2 {
            files.push(ManifestFileEntry {
                path: ValidatedRelPath::parse(
                    &format!("d_{d:02}/file_{f:02}.bin"),
                    cfg.max_folder_depth,
                )
                .unwrap(),
                size: 16,
            });
        }
    }
    let (m_bytes, m_hash) = compute_manifest_digest(&root_name, &dirs, &files, budgets).unwrap();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x81; 16]),
        root_name: folder_name.into(),
        file_count: files.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes: 24 * 16,
        manifest_bytes: m_bytes,
        manifest_hash: m_hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let val = ValidatedFolderOffer::validate(&[0x82; 32], &offer, &cfg).unwrap();
    let mut dec = StreamingManifestDecoder::new(val, budgets.clone()).unwrap();
    let mut enc = CanonicalManifestEncoder::new(
        &root_name,
        &dirs,
        &files,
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
    let payload = [0xABu8; 16];
    let fhash = *blake3::hash(&payload).as_bytes();
    let mut cache = dropsite_transfers::DirHandleCache::new();
    for e in manifest.files() {
        let (mut f, p) = staged
            .create_staged_file_exclusive(&e.path, &mut cache, budgets)
            .unwrap();
        f.write_all(&payload).unwrap();
        drop((f, p));
    }
    cache.clear();
    let file_roots = vec![fhash; manifest.files().len()];
    let mut th = FolderTreeRootHasher::new(&m_hash);
    for r in &file_roots {
        th.push_file_root(r);
    }
    let _ = finalize_folder_durable_with_hooks(
        root,
        staged,
        &manifest,
        th.finalize(),
        &file_roots,
        DurabilityLevel::FullDirectoryAndFileSync,
        budgets,
        &cancel,
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
        |_| {},
    )
    .unwrap();
}

/// Standalone process-isolated P1-04 peak OS file descriptor audit: measures live `/proc/self/fd`
/// peaks via a dedicated high-frequency sampler thread during concurrent deep-48 cleanup (with
/// `max_open_files` saturated) and concurrent crash recovery, verifying bounded peak handles and
/// zero FD leaks.
#[test]
fn test_p1_04_peak_os_fds_bounded_under_concurrent_deep_cleanup_and_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = tmp.path().join("recv");
    let baseline_before_root = count_open_fds();
    let root = Arc::new(ConfinedReceiveRoot::open(&recv_dir).unwrap());
    assert_eq!(
        root.persistent_handle_count(),
        PERSISTENT_RECEIVE_ROOT_HANDLES
    );
    assert_eq!(
        root.emergency_cleanup_handle_allowance(),
        DEFAULT_EMERGENCY_CLEANUP_HANDLE_ALLOWANCE
    );

    let setup_budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    // Prepare 4 deep-48 staged folder trees for concurrent saturated cleanup + 2 for mixed phase.
    let cleanup_keys = [
        "10101010101010101010101010101010",
        "20202020202020202020202020202020",
        "30303030303030303030303030303030",
        "40404040404040404040404040404040",
        "50505050505050505050505050505050",
        "60606060606060606060606060606060",
    ];
    let mut staged_cleanups = Vec::new();
    for key in cleanup_keys {
        let s = root
            .create_staged_folder_transfer(
                key,
                setup_budgets.try_acquire_open_file().unwrap(),
                setup_budgets.try_acquire_open_file().unwrap(),
                setup_budgets.try_acquire_open_file().unwrap(),
            )
            .unwrap();
        let tree = recv_dir
            .join(STAGING_DIR_NAME)
            .join(key)
            .join("payload-tree");
        populate_deep_tree(&tree, 48, 2);
        staged_cleanups.push(s);
    }

    let rec_keys = [
        "70707070707070707070707070707070",
        "80808080808080808080808080808080",
    ];
    stage_post_rename_crash_folder(&root, &setup_budgets, rec_keys[0], "RecA");
    stage_post_rename_crash_folder(&root, &setup_budgets, rec_keys[1], "RecB");

    let baseline_with_staged = count_open_fds();
    let stop = Arc::new(AtomicBool::new(false));
    let peak_os_fds = Arc::new(AtomicUsize::new(baseline_with_staged.unwrap_or(0)));
    let sampler = {
        let stop = stop.clone();
        let peak = peak_os_fds.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Some(n) = count_open_fds() {
                    peak.fetch_max(n, Ordering::Relaxed);
                }
                std::thread::yield_now();
            }
        })
    };

    // Phase A: 4 concurrent deep-48 cleanups while ordinary transfer open-file budget is 100% full!
    let saturated_budgets = ResourceBudgetManager::new(TransferBudgetConfig {
        max_open_files: 4,
        ..TransferBudgetConfig::default()
    });
    let held_permits: Vec<_> = (0..4)
        .map(|_| saturated_budgets.try_acquire_open_file().unwrap())
        .collect();
    assert!(saturated_budgets.try_acquire_open_file().is_err());

    let phase_a_items: Vec<_> = staged_cleanups.drain(0..4).collect();
    std::thread::scope(|sc| {
        for item in phase_a_items {
            let r = root.clone();
            sc.spawn(move || item.cleanup(&r).unwrap());
        }
    });
    drop(held_permits);
    assert_eq!(root.active_cleanup_handles(), 0);
    assert!(root.peak_cleanup_handles() <= root.emergency_cleanup_handle_allowance());

    // Phase B: 2 concurrent deep-48 cleanups + 2 concurrent full folder recoveries simultaneously.
    let rec_budgets = ResourceBudgetManager::new(TransferBudgetConfig {
        max_open_files: 12,
        ..TransferBudgetConfig::default()
    });
    std::thread::scope(|sc| {
        for item in staged_cleanups {
            let r = root.clone();
            sc.spawn(move || item.cleanup(&r).unwrap());
        }
        for key in rec_keys {
            let r = root.clone();
            let b = rec_budgets.clone();
            sc.spawn(move || {
                let out = recover_post_finalization_crash_with_budgets(&r, key, &b).unwrap();
                assert!(matches!(
                    out,
                    RecoveryOutcome::RecoveredCompleted { .. }
                        | RecoveryOutcome::RecoveredIdentityUncertain { .. }
                ));
            });
        }
    });

    stop.store(true, Ordering::Relaxed);
    sampler.join().unwrap();

    assert_eq!(root.active_cleanup_handles(), 0);
    assert_eq!(setup_budgets.snapshot().active_open_files, 0);
    assert_eq!(rec_budgets.snapshot().active_open_files, 0);
    assert!(root.peak_cleanup_handles() > 0);
    assert!(root.peak_cleanup_handles() <= root.emergency_cleanup_handle_allowance());

    let after_fds = count_open_fds();
    let peak_fds = peak_os_fds.load(Ordering::Relaxed);
    let persistent = root.persistent_handle_count();
    let peak_cleanup = root.peak_cleanup_handles();
    let allowance = root.emergency_cleanup_handle_allowance();
    let rec_peak = rec_budgets.peak_open_files();
    drop(root);
    let after_drop_root = count_open_fds();

    if let (Some(base_pre), Some(after_root), Some(after_drop)) =
        (baseline_before_root, after_fds, after_drop_root)
    {
        let peak_delta_from_pre = peak_fds.saturating_sub(base_pre);
        // Theoretical ceiling during Phase B:
        // persistent root (2) + staged setup handles already open at start (6*3=18 max during Phase A)
        // + rec_budgets max_open_files (12) + emergency cleanup allowance (15) + sampler's /proc/self/fd (1).
        let theoretical_max = persistent + 18 + rec_budgets.config().max_open_files + allowance + 2;
        eprintln!(
            "HANDLE_PEAK_AUDIT baseline_pre_root={base_pre} after_with_root={after_root} \
             after_drop_root={after_drop} peak_os_fds={peak_fds} peak_os_delta={peak_delta_from_pre} \
             persistent_root_handles={persistent} recovery_budget_peak={rec_peak} \
             cleanup_peak_handles={peak_cleanup} cleanup_allowance={allowance}"
        );
        assert_eq!(
            after_root,
            base_pre + persistent,
            "ConfinedReceiveRoot must hold exact persistent handle count"
        );
        assert_eq!(
            after_drop, base_pre,
            "zero OS file descriptors leaked after cleanup, recovery, and root drop"
        );
        assert!(
            peak_delta_from_pre <= theoretical_max,
            "measured OS peak FD delta ({peak_delta_from_pre}) exceeded bounded ceiling ({theoretical_max})"
        );
    }
}
