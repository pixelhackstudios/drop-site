use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, FolderTreeRootHasher, MAX_MANIFEST_CHUNK_BYTES,
    PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    CanonicalManifestEncoder, ConfinedReceiveRoot, DEFAULT_MAX_MANIFEST_MEMORY_BYTES,
    DurabilityLevel, FinalizeFaultHooks, FinalizeOutcome, RecoveryOutcome, ResourceBudgetManager,
    ScannedFolderPlan, StreamingManifestDecoder, TransferBudgetConfig, ValidatedFolderOffer,
    finalize_folder_durable_with_hooks, persist_recovery_manifest,
    recover_post_finalization_crash_with_budgets,
};

struct CountingAlloc;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static TEST_SERIAL: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let cur = LIVE.load(Ordering::Relaxed);
        PEAK.fetch_max(cur.saturating_add(new_size), Ordering::Relaxed);
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                let delta = new_size - layout.size();
                let live = LIVE.fetch_add(delta, Ordering::Relaxed) + delta;
                PEAK.fetch_max(live, Ordering::Relaxed);
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn measure_peak<T, F: FnOnce() -> T>(f: F) -> (T, usize) {
    let start = LIVE.load(Ordering::SeqCst);
    PEAK.store(start, Ordering::SeqCst);
    let out = f();
    let peak = PEAK.load(Ordering::SeqCst);
    (out, peak.saturating_sub(start))
}

#[test]
fn test_p1_01_wide_directory_5k_allocator_peak_bounded_by_budget() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let wide = tmp.path().join("Wide5k");
    fs::create_dir_all(&wide).unwrap();
    for i in 0..5_000u32 {
        fs::write(wide.join(format!("wide_item_{i:05}.dat")), b"ab").unwrap();
    }

    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);
    let (plan, alloc_peak) =
        measure_peak(|| ScannedFolderPlan::scan(&wide, budgets.clone(), &cancel).unwrap());
    let budget_peak = budgets.peak_manifest_memory_bytes();
    eprintln!(
        "ALLOC_AUDIT_WIDE_5K entries=5000 allocator_peak_delta_bytes={alloc_peak} \
         budget_peak_reserved_bytes={budget_peak} budget_cap_bytes={DEFAULT_MAX_MANIFEST_MEMORY_BYTES}"
    );
    assert_eq!(plan.files().len(), 5_000);
    assert!(budget_peak <= DEFAULT_MAX_MANIFEST_MEMORY_BYTES);
    assert!(
        budget_peak >= alloc_peak,
        "wide-dir budget peak ({budget_peak}) must bound allocator peak ({alloc_peak})"
    );
    drop(plan);
    assert_eq!(budgets.snapshot().reserved_manifest_memory_bytes, 0);
    assert_eq!(budgets.snapshot().active_open_files, 0);
}

fn stage_plan_for_audit(
    src: &std::path::Path,
    root: &ConfinedReceiveRoot,
    budgets: &ResourceBudgetManager,
    key: &str,
    payload: &[u8],
) -> (
    dropsite_transfers::StagedFolderTransfer,
    dropsite_transfers::BudgetedFolderManifest,
    [u8; 32],
    Vec<[u8; 32]>,
) {
    let cancel = AtomicBool::new(false);
    let plan = ScannedFolderPlan::scan(src, budgets.clone(), &cancel).unwrap();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x7A; 16]),
        root_name: plan.root_name().as_str().to_owned(),
        file_count: plan.files().len() as u64,
        dir_count: plan.dirs().len() as u64,
        total_bytes: plan.total_bytes(),
        manifest_bytes: plan.manifest_bytes(),
        manifest_hash: plan.manifest_hash(),
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let val = ValidatedFolderOffer::validate(&[0x7B; 32], &offer, budgets.config()).unwrap();
    let mut dec = StreamingManifestDecoder::new(val, budgets.clone()).unwrap();
    let mut enc = CanonicalManifestEncoder::new(
        plan.root_name(),
        plan.dirs(),
        plan.files(),
        budgets.clone(),
        MAX_MANIFEST_CHUNK_BYTES,
    )
    .unwrap();
    while let Some(c) = enc.next_chunk().unwrap() {
        dec.push_chunk(c.data()).unwrap();
    }
    drop(enc);
    let manifest = dec.finish().unwrap();
    drop(plan);

    let file_hash = *blake3::hash(payload).as_bytes();
    let file_roots = vec![file_hash; manifest.files().len()];
    let mut th = FolderTreeRootHasher::new(&manifest.manifest_hash());
    for r in &file_roots {
        th.push_file_root(r);
    }
    let tree_root = th.finalize();

    let staged = root
        .create_staged_folder_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    staged
        .create_manifest_dirs(&manifest, budgets, &cancel, |_| {})
        .unwrap();
    let mut cache = dropsite_transfers::DirHandleCache::new();
    for entry in manifest.files() {
        let (mut f, p) = staged
            .create_staged_file_exclusive(&entry.path, &mut cache, budgets)
            .unwrap();
        f.write_all(payload).unwrap();
        drop((f, p));
    }
    cache.clear();
    (staged, manifest, tree_root, file_roots)
}

#[test]
fn test_p1_02_p1_06_recovery_manifest_finalize_recovery_and_cleanup_allocator_audit() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("Lifecycle1k");
    for d in 0..20u32 {
        let dir = src.join(format!("dir_{d:02}"));
        fs::create_dir_all(&dir).unwrap();
        for f in 0..50u32 {
            fs::write(dir.join(format!("file_{f:03}.bin")), b"hello-recovery").unwrap();
        }
    }

    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);
    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let key = "77777777777777777777777777777777";
    let (staged, manifest, tree_root, file_roots) =
        stage_plan_for_audit(&src, &root, &budgets, key, b"hello-recovery");

    // 1. Measure streaming persist_recovery_manifest peak RAM (must be O(1) ~<= 160 KiB, NOT manifest size!).
    let (_, persist_peak) = measure_peak(|| {
        persist_recovery_manifest(&staged.transfer_dir, &manifest, &file_roots, &budgets).unwrap()
    });

    // 2. Measure complete finalization (simulating post-rename crash so we can measure recovery too).
    let (fin, fin_peak) = measure_peak(|| {
        finalize_folder_durable_with_hooks(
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
        .unwrap()
    });
    assert!(matches!(
        fin,
        FinalizeOutcome::FinalizedDurabilityUncertain { .. }
    ));
    drop((file_roots, manifest));
    assert_eq!(budgets.snapshot().reserved_manifest_memory_bytes, 0);

    // 3. Measure full recovery (streaming manifest load + commitment verify + CSR tree verify + cleanup).
    let rec_budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let (rec_out, rec_peak) = measure_peak(|| {
        recover_post_finalization_crash_with_budgets(&root, key, &rec_budgets).unwrap()
    });
    let rec_budget_peak = rec_budgets.peak_manifest_memory_bytes();
    let rec_open_peak = rec_budgets.peak_open_files();
    assert!(matches!(
        rec_out,
        RecoveryOutcome::RecoveredCompleted { .. }
            | RecoveryOutcome::RecoveredIdentityUncertain { .. }
    ));

    // 4. Measure iterative cleanup peak RAM on a staged 1,000-file tree.
    let key_c = "88888888888888888888888888888888";
    let staged_c = root
        .create_staged_folder_transfer(
            key_c,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let c_tree = recv_dir
        .join(".dropsite-staging")
        .join(key_c)
        .join("payload-tree");
    for d in 0..20u32 {
        let dir = c_tree.join(format!("dir_{d:02}"));
        fs::create_dir_all(&dir).unwrap();
        for f in 0..50u32 {
            fs::write(dir.join(format!("f_{f:03}.bin")), b"x").unwrap();
        }
    }
    let (_, cleanup_peak) = measure_peak(|| staged_c.cleanup(&root).unwrap());

    eprintln!(
        "ALLOC_AUDIT_LIFECYCLE_1K persist_manifest_peak={persist_peak} finalize_peak={fin_peak} \
         recovery_alloc_peak={rec_peak} recovery_budget_peak={rec_budget_peak} \
         recovery_open_files_peak={rec_open_peak} cleanup_peak={cleanup_peak}"
    );
    assert!(
        persist_peak <= 256 * 1024,
        "persist_recovery_manifest RAM too high: {persist_peak}"
    );
    assert!(
        rec_budget_peak >= rec_peak,
        "budget peak ({rec_budget_peak}) < alloc peak ({rec_peak})"
    );
    assert!(
        rec_open_peak <= 6,
        "recovery open-handle peak must stay O(1), got {rec_open_peak}"
    );
    assert_eq!(rec_budgets.snapshot().reserved_manifest_memory_bytes, 0);
    assert_eq!(rec_budgets.snapshot().active_open_files, 0);
    assert_eq!(budgets.snapshot().active_open_files, 0);
}

#[test]
fn test_p1_03_directory_heavy_recovery_csr_and_hash_scratch_allocator_audit() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("DirHeavy2k");
    for a in 0..40u32 {
        for b in 0..50u32 {
            let dir = src.join(format!("g_{a:02}")).join(format!("d_{b:02}"));
            fs::create_dir_all(&dir).unwrap();
            if b < 5 {
                fs::write(dir.join("leaf.bin"), b"dir-heavy-payload").unwrap();
            }
        }
    }

    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);
    let root = ConfinedReceiveRoot::open(&tmp.path().join("recv")).unwrap();
    let key = "99999999999999999999999999999999";
    let (staged, manifest, tree_root, file_roots) =
        stage_plan_for_audit(&src, &root, &budgets, key, b"dir-heavy-payload");
    assert_eq!(manifest.dirs().len(), 2_040);
    assert_eq!(manifest.files().len(), 200);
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
    drop((file_roots, manifest));

    let rec_budgets = ResourceBudgetManager::new(TransferBudgetConfig {
        max_manifest_memory_bytes: 1024 * 1024,
        ..TransferBudgetConfig::default()
    });
    let (rec_out, rec_alloc_peak) = measure_peak(|| {
        recover_post_finalization_crash_with_budgets(&root, key, &rec_budgets).unwrap()
    });
    let rec_budget_peak = rec_budgets.peak_manifest_memory_bytes();
    eprintln!(
        "ALLOC_AUDIT_DIR_HEAVY_RECOVERY dirs=2040 files=200 recovery_alloc_peak={rec_alloc_peak} \
         recovery_budget_peak={rec_budget_peak} budget_cap=1048576"
    );
    assert!(matches!(
        rec_out,
        RecoveryOutcome::RecoveredCompleted { .. }
            | RecoveryOutcome::RecoveredIdentityUncertain { .. }
    ));
    assert!(
        rec_budget_peak >= rec_alloc_peak,
        "dir-heavy recovery budget peak ({rec_budget_peak}) must bound allocator peak ({rec_alloc_peak})"
    );
    assert_eq!(rec_budgets.snapshot().reserved_manifest_memory_bytes, 0);
    assert_eq!(rec_budgets.snapshot().active_open_files, 0);
}
