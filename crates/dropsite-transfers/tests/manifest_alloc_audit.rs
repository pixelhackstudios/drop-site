use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, MAX_MANIFEST_CHUNK_BYTES, MAX_MANIFEST_RECORD_BYTES,
    ManifestFileRecord, PROTOCOL_VERSION_V2, TransferId, decode_canonical_bounded,
    encode_cde_bounded,
};
use dropsite_transfers::{
    CanonicalManifestEncoder, DEFAULT_MAX_MANIFEST_MEMORY_BYTES, ENCODER_SCRATCH_BYTES,
    FIXED_DECODE_SCRATCH_BYTES, ManifestFileEntry, ResourceBudgetManager, StreamingManifestDecoder,
    TransferBudgetConfig, ValidatedFileName, ValidatedFolderOffer, ValidatedRelPath,
    compute_manifest_digest, normalized_collision_path,
};

struct CountingAlloc;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn update_peak(candidate: usize) {
    PEAK.fetch_max(candidate, Ordering::Relaxed);
}

// SAFETY: Thin atomic accounting wrapper delegating all allocation operations to `std::alloc::System`.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            update_peak(live);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            update_peak(live);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Conservatively record transient old+new allocation overlap before realloc completes.
        let cur = LIVE.load(Ordering::Relaxed);
        update_peak(cur.saturating_add(new_size));
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                let delta = new_size - layout.size();
                let live = LIVE.fetch_add(delta, Ordering::Relaxed) + delta;
                update_peak(live);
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

/// Build an adversarial max-length (`~4,079` B) relative path composed of U+0390 (`ΐ`, 2 UTF-8 B
/// -> 6 UTF-8 B under NFD+casefold = 3x worst-case byte expansion) across 16 max-width segments.
fn adversarial_3x_unicode_path(max_depth: usize) -> ValidatedRelPath {
    let seg = "\u{0390}".repeat(127); // 254 UTF-8 bytes <= 255
    let raw = (0..16).map(|_| seg.as_str()).collect::<Vec<_>>().join("/");
    assert_eq!(raw.len(), 4079);
    ValidatedRelPath::parse(&raw, max_depth).unwrap()
}

#[test]
fn test_p1_01_p1_04_adversarial_cbor_and_unicode_scratch_peaks() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let cfg = TransferBudgetConfig::default();
    let adv_path = adversarial_3x_unicode_path(cfg.max_folder_depth);
    let rec = ManifestFileRecord {
        path: adv_path.as_str().to_owned(),
        size: u64::MAX / 2,
    };

    // 1. Worst-case single-record canonical CBOR encoding peak vs ENCODER_SCRATCH_BYTES.
    let (encoded, enc_alloc) =
        measure_alloc(|| encode_cde_bounded(&rec, MAX_MANIFEST_RECORD_BYTES).unwrap());
    // 2. Worst-case single-record canonical CBOR decoding peak vs FIXED_DECODE_SCRATCH_BYTES.
    let (decoded, dec_alloc) = measure_alloc(|| {
        decode_canonical_bounded::<ManifestFileRecord>(&encoded, MAX_MANIFEST_RECORD_BYTES).unwrap()
    });
    assert_eq!(decoded.path, adv_path.as_str());
    // 3. Worst-case 3x Unicode D145 expansion peak (4,079 B -> ~12,207 B) vs FIXED_DECODE_SCRATCH_BYTES.
    let (ckey, uni_alloc) = measure_alloc(|| normalized_collision_path(&adv_path));
    assert!(ckey.len() > adv_path.as_str().len() * 2);

    eprintln!(
        "ALLOC_AUDIT_ADVERSARIAL record_bytes={} cbor_enc_peak={} encoder_scratch_cap={} \
         cbor_dec_peak={} unicode_3x_peak={} unicode_expanded_bytes={} decoder_scratch_cap={}",
        encoded.len(),
        enc_alloc.peak_delta,
        ENCODER_SCRATCH_BYTES,
        dec_alloc.peak_delta,
        uni_alloc.peak_delta,
        ckey.len(),
        FIXED_DECODE_SCRATCH_BYTES,
    );
    assert!(
        enc_alloc.peak_delta + MAX_MANIFEST_RECORD_BYTES + 4 <= ENCODER_SCRATCH_BYTES,
        "encoder scratch cap {} must cover pending buffer + worst-case CBOR encode peak {}",
        ENCODER_SCRATCH_BYTES,
        enc_alloc.peak_delta
    );
    assert!(
        dec_alloc.peak_delta.max(uni_alloc.peak_delta) + MAX_MANIFEST_RECORD_BYTES
            <= FIXED_DECODE_SCRATCH_BYTES,
        "decoder scratch cap {} must cover partial_rec + worst-case CBOR/Unicode peak ({}, {})",
        FIXED_DECODE_SCRATCH_BYTES,
        dec_alloc.peak_delta,
        uni_alloc.peak_delta
    );
}

fn build_offer(
    root: &str,
    dirs: &[ValidatedRelPath],
    files: &[ManifestFileEntry],
    cfg: &TransferBudgetConfig,
    tid: u8,
) -> ValidatedFolderOffer {
    let root_name = ValidatedFileName::parse(root).unwrap();
    let enc_mgr = ResourceBudgetManager::new(cfg.clone());
    let (manifest_bytes, hash) =
        compute_manifest_digest(&root_name, dirs, files, &enc_mgr).unwrap();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([tid; 16]),
        root_name: root.into(),
        file_count: files.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes: files.iter().map(|f| f.size).sum(),
        manifest_bytes,
        manifest_hash: hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    ValidatedFolderOffer::validate(&[0x44; 32], &offer, cfg).unwrap()
}

#[test]
fn test_p1_01_p1_04_100k_manifest_allocator_instrumented_peak_vs_budget() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let cfg = TransferBudgetConfig::default();
    let root_name = ValidatedFileName::parse("AllocCorpus100k").unwrap();
    let mut dirs = Vec::with_capacity(1_000);
    let mut files = Vec::with_capacity(99_000);
    for d in 0..1_000u32 {
        let dir_path = format!("bucket_{d:04}");
        dirs.push(ValidatedRelPath::parse(&dir_path, cfg.max_folder_depth).unwrap());
        for f in 0..99u32 {
            let file_path = format!("{dir_path}/asset_{f:03}.bin");
            files.push(ManifestFileEntry {
                path: ValidatedRelPath::parse(&file_path, cfg.max_folder_depth).unwrap(),
                size: 4096,
            });
        }
    }
    let validated = build_offer("AllocCorpus100k", &dirs, &files, &cfg, 0x88);
    let manifest_bytes = validated.manifest_bytes;

    // Measure live GlobalAlloc peak across full streaming encode + decode + finish.
    let shared_mgr = ResourceBudgetManager::new(cfg);
    let (budgeted, alloc_report) = measure_alloc(|| {
        let mut dec = StreamingManifestDecoder::new(validated, shared_mgr.clone()).unwrap();
        let mut enc = CanonicalManifestEncoder::new(
            &root_name,
            &dirs,
            &files,
            shared_mgr.clone(),
            MAX_MANIFEST_CHUNK_BYTES,
        )
        .unwrap();
        while let Some(chunk) = enc.next_chunk().unwrap() {
            dec.push_chunk(chunk.data()).unwrap();
            drop(chunk);
        }
        drop(enc);
        dec.finish().unwrap()
    });
    let budget_peak_reserved = shared_mgr.peak_manifest_memory_bytes();
    let retained_reserved = budgeted.accounted_bytes();
    let calc_retained = budgeted.calculated_retained_bytes();
    let alloc_retained_live = alloc_report.end_live_delta;
    let alloc_peak = alloc_report.peak_delta;

    eprintln!(
        "ALLOC_AUDIT_100K entries=100000 encoded_bytes={manifest_bytes} \
         allocator_peak_delta_bytes={alloc_peak} budget_peak_reserved_bytes={budget_peak_reserved} \
         allocator_retained_live_bytes={alloc_retained_live} \
         budget_retained_reserved_bytes={retained_reserved} \
         calculated_retained_bytes={calc_retained} \
         budget_cap_bytes={DEFAULT_MAX_MANIFEST_MEMORY_BYTES}"
    );

    assert!(alloc_peak <= DEFAULT_MAX_MANIFEST_MEMORY_BYTES);
    assert!(budget_peak_reserved <= DEFAULT_MAX_MANIFEST_MEMORY_BYTES);
    assert!(budget_peak_reserved >= alloc_peak);
    assert!(retained_reserved >= alloc_retained_live);
    assert!(retained_reserved >= calc_retained);

    drop(budgeted);
    assert_eq!(shared_mgr.snapshot().reserved_manifest_memory_bytes, 0);
}

#[test]
fn test_p1_01_transient_rehash_and_realloc_overlap_enforced_by_tight_budget() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let cfg = TransferBudgetConfig::default();
    let root_name = ValidatedFileName::parse("OverlapTest").unwrap();
    let dirs = vec![ValidatedRelPath::parse("d", cfg.max_folder_depth).unwrap()];
    let files: Vec<ManifestFileEntry> = (0..2_000u32)
        .map(|i| ManifestFileEntry {
            path: ValidatedRelPath::parse(&format!("d/f_{i:04}.dat"), cfg.max_folder_depth)
                .unwrap(),
            size: 16,
        })
        .collect();
    let validated = build_offer("OverlapTest", &dirs, &files, &cfg, 0x66);
    let enc_mgr = ResourceBudgetManager::new(cfg.clone());

    let full_mgr = ResourceBudgetManager::new(cfg);
    let mut dec = StreamingManifestDecoder::new(validated.clone(), full_mgr.clone()).unwrap();
    let mut enc = CanonicalManifestEncoder::new(
        &root_name,
        &dirs,
        &files,
        enc_mgr.clone(),
        MAX_MANIFEST_CHUNK_BYTES,
    )
    .unwrap();
    while let Some(chunk) = enc.next_chunk().unwrap() {
        dec.push_chunk(chunk.data()).unwrap();
    }
    let steady_before_finish = full_mgr.snapshot().reserved_manifest_memory_bytes;
    let peak_with_overlap = full_mgr.peak_manifest_memory_bytes();
    assert!(
        peak_with_overlap > steady_before_finish,
        "transient old+new table overlap ({peak_with_overlap}) must exceed steady-state ({steady_before_finish})"
    );
    drop(dec.finish().unwrap());

    // Cap exactly at steady-state (below peak_with_overlap): MUST reject during rehash/realloc overlap!
    let cap_mgr = ResourceBudgetManager::new(TransferBudgetConfig {
        max_manifest_memory_bytes: steady_before_finish,
        ..TransferBudgetConfig::default()
    });
    let mut dec2 = StreamingManifestDecoder::new(validated, cap_mgr.clone()).unwrap();
    let mut enc2 =
        CanonicalManifestEncoder::new(&root_name, &dirs, &files, enc_mgr, MAX_MANIFEST_CHUNK_BYTES)
            .unwrap();
    let mut rejected = false;
    while let Some(chunk) = enc2.next_chunk().unwrap() {
        if dec2.push_chunk(chunk.data()).is_err() {
            rejected = true;
            break;
        }
    }
    assert!(
        rejected,
        "cap below transient overlap peak must reject before allocating"
    );
    drop(dec2);
    assert_eq!(cap_mgr.snapshot().reserved_manifest_memory_bytes, 0);
}
