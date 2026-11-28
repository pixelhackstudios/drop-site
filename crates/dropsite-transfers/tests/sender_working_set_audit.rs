use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use dropsite_protocol::{
    MAX_CBOR_COLLECTION_ITEMS, MAX_MANIFEST_CHUNK_BYTES, MAX_MANIFEST_RECORD_BYTES,
    ManifestFileRecord, decode_canonical_bounded, decode_canonical_bounded_with_limits,
};
use dropsite_transfers::{
    CanonicalManifestEncoder, DEFAULT_MAX_MANIFEST_MEMORY_BYTES, FIXED_DECODE_SCRATCH_BYTES,
    ResourceBudgetManager, ScannedFolderPlan, TransferBudgetConfig,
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

struct AllocReport {
    peak_delta: usize,
    end_live_delta: usize,
}

fn measure_alloc<T, F: FnOnce() -> T>(f: F) -> (T, AllocReport) {
    let start = LIVE.load(Ordering::SeqCst);
    PEAK.store(start, Ordering::SeqCst);
    let out = f();
    let peak = PEAK.load(Ordering::SeqCst);
    let end = LIVE.load(Ordering::SeqCst);
    (
        out,
        AllocReport {
            peak_delta: peak.saturating_sub(start),
            end_live_delta: end.saturating_sub(start),
        },
    )
}

/// Slice 1 Review Carry-Forward `P2-01`: measure allocator-instrumented peak for structurally
/// permitted (passes CBOR preflight) but schema-invalid CBOR records packed with maps & arrays
/// right up to `MAX_CBOR_COLLECTION_ITEMS` (`1,024`) inside `MAX_MANIFEST_RECORD_BYTES`.
#[test]
fn test_p2_01_malformed_schema_invalid_cbor_near_collection_ceiling_peak() {
    let _guard = TEST_SERIAL.lock().unwrap();

    // Case A: Map with 1,024 distinct integer keys (`0..1024`) mapping to empty arrays (`[]`).
    // Passes preflight (`total_items == 1024`, depth <= 2, bytes <= 4608), fails ManifestFileRecord schema.
    let mut big_map = vec![0xB9u8];
    big_map.extend_from_slice(&(MAX_CBOR_COLLECTION_ITEMS as u16).to_be_bytes());
    for i in 0..MAX_CBOR_COLLECTION_ITEMS {
        if i < 24 {
            big_map.push(i as u8);
        } else if i <= 255 {
            big_map.push(0x18);
            big_map.push(i as u8);
        } else {
            big_map.push(0x19);
            big_map.extend_from_slice(&(i as u16).to_be_bytes());
        }
        big_map.push(0x80); // empty array value
    }
    assert!(big_map.len() <= MAX_MANIFEST_RECORD_BYTES);

    let (res_a, alloc_a) = measure_alloc(|| {
        decode_canonical_bounded::<ManifestFileRecord>(&big_map, MAX_MANIFEST_RECORD_BYTES)
    });
    assert!(res_a.is_err());

    // Case B: Array of 512 single-entry maps `[{0: 1}, ...]` (`total_items = 512 + 512 = 1024`,
    // forcing 512 separate heap `Vec` allocations inside `ciborium::Value`!).
    let mut nested_maps = vec![0x99u8];
    nested_maps.extend_from_slice(&512u16.to_be_bytes());
    for _ in 0..512 {
        nested_maps.extend_from_slice(&[0xA1, 0x00, 0x01]);
    }
    assert!(nested_maps.len() <= MAX_MANIFEST_RECORD_BYTES);

    let (res_b, alloc_b) = measure_alloc(|| {
        decode_canonical_bounded::<ManifestFileRecord>(&nested_maps, MAX_MANIFEST_RECORD_BYTES)
    });
    assert!(res_b.is_err());

    // Defense-in-depth manifest record limits (depth <= 2, items <= 16): rejected in zero-alloc preflight!
    let (res_a_tight, alloc_a_tight) = measure_alloc(|| {
        decode_canonical_bounded_with_limits::<ManifestFileRecord>(
            &big_map,
            MAX_MANIFEST_RECORD_BYTES,
            2,
            16,
        )
    });
    assert!(res_a_tight.is_err());
    let (res_b_tight, alloc_b_tight) = measure_alloc(|| {
        decode_canonical_bounded_with_limits::<ManifestFileRecord>(
            &nested_maps,
            MAX_MANIFEST_RECORD_BYTES,
            2,
            16,
        )
    });
    assert!(res_b_tight.is_err());

    eprintln!(
        "ALLOC_AUDIT_MALFORMED_CBOR big_map_bytes={} big_map_peak={} big_map_tight_peak={} \
         nested_maps_bytes={} nested_maps_peak={} nested_maps_tight_peak={} decoder_scratch_cap={}",
        big_map.len(),
        alloc_a.peak_delta,
        alloc_a_tight.peak_delta,
        nested_maps.len(),
        alloc_b.peak_delta,
        alloc_b_tight.peak_delta,
        FIXED_DECODE_SCRATCH_BYTES,
    );
    assert!(
        alloc_a_tight.peak_delta <= 256,
        "preflight should reject without Value allocation"
    );
    assert!(
        alloc_b_tight.peak_delta <= 256,
        "preflight should reject without Value allocation"
    );
    // Verify BOTH adversarial malformed inputs fit cleanly inside FIXED_DECODE_SCRATCH_BYTES!
    assert!(
        alloc_a.peak_delta + MAX_MANIFEST_RECORD_BYTES <= FIXED_DECODE_SCRATCH_BYTES,
        "big_map peak {} + partial {} exceeded decoder scratch cap {}",
        alloc_a.peak_delta,
        MAX_MANIFEST_RECORD_BYTES,
        FIXED_DECODE_SCRATCH_BYTES
    );
    assert!(
        alloc_b.peak_delta + MAX_MANIFEST_RECORD_BYTES <= FIXED_DECODE_SCRATCH_BYTES,
        "nested_maps peak {} + partial {} exceeded decoder scratch cap {}",
        alloc_b.peak_delta,
        MAX_MANIFEST_RECORD_BYTES,
        FIXED_DECODE_SCRATCH_BYTES
    );
}

/// Slice 1 Review Carry-Forward `P2-02`: Measure the COMPLETE sender working set (real filesystem
/// scanning + retained identity/evidence records + `dir_identity_index` + streaming manifest
/// encoding) on 10,000 real files on disk using `#[global_allocator]`.
#[test]
fn test_p2_02_complete_sender_working_set_10k_real_files_allocator_audit() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let root_path = tmp.path().join("SenderCorpus10k");
    for d in 0..100u32 {
        let dir = root_path.join(format!("bucket_{d:03}"));
        fs::create_dir_all(&dir).unwrap();
        for f in 0..100u32 {
            fs::write(dir.join(format!("item_{f:03}.dat")), b"xy").unwrap();
        }
    }

    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();

    let (plan, alloc_report) = measure_alloc(|| {
        let plan = ScannedFolderPlan::scan(&root_path, budgets.clone(), &cancel).unwrap();
        let mut enc = CanonicalManifestEncoder::new(
            plan.root_name(),
            plan.dirs(),
            plan.files(),
            budgets.clone(),
            MAX_MANIFEST_CHUNK_BYTES,
        )
        .unwrap();
        while let Some(chunk) = enc.next_chunk().unwrap() {
            drop(chunk);
        }
        drop(enc);
        plan
    });
    let elapsed_ms = t0.elapsed().as_millis();
    let budget_peak = budgets.peak_manifest_memory_bytes();
    let retained_reserved = plan.accounted_bytes();
    let calc_retained = plan.calculated_retained_bytes();
    let alloc_peak = alloc_report.peak_delta;
    let alloc_retained = alloc_report.end_live_delta;

    eprintln!(
        "ALLOC_AUDIT_SENDER_10K entries={} manifest_bytes={} \
         allocator_peak_delta_bytes={alloc_peak} budget_peak_reserved_bytes={budget_peak} \
         allocator_retained_live_bytes={alloc_retained} \
         budget_retained_reserved_bytes={retained_reserved} \
         calculated_retained_bytes={calc_retained} \
         budget_cap_bytes={DEFAULT_MAX_MANIFEST_MEMORY_BYTES} elapsed_ms={elapsed_ms}",
        plan.dirs().len() + plan.files().len(),
        plan.manifest_bytes(),
    );

    assert_eq!(plan.dirs().len(), 100);
    assert_eq!(plan.files().len(), 10_000);
    assert!(alloc_peak <= DEFAULT_MAX_MANIFEST_MEMORY_BYTES);
    assert!(budget_peak <= DEFAULT_MAX_MANIFEST_MEMORY_BYTES);
    assert!(
        budget_peak >= alloc_peak,
        "sender budget peak ({budget_peak}) must bound allocator-instrumented peak ({alloc_peak})"
    );
    assert!(
        retained_reserved >= calc_retained,
        "sender retained reservation ({retained_reserved}) must bound calculated retained ({calc_retained})"
    );
    drop(plan);
    assert_eq!(budgets.snapshot().active_open_files, 0);
    assert_eq!(budgets.snapshot().reserved_manifest_memory_bytes, 0);
}
