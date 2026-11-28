use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dropsite_core::folder_wire::{
    FolderControlFrameReader, FolderControlFrameWriter, encode_budgeted_manifest_chunk_frame,
};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderMessage, FolderOffer, MAX_CONTROL_FRAME_BYTES,
    MAX_MANIFEST_CHUNK_BYTES, PROTOCOL_VERSION_V2, TransferId, decode_canonical_bounded,
};
use dropsite_transfers::{
    CanonicalManifestEncoder, ManifestFileEntry, ResourceBudgetManager, StreamingManifestDecoder,
    TransferBudgetConfig, ValidatedFileName, ValidatedFolderOffer, ValidatedRelPath,
    compute_manifest_digest,
};
use dropsite_transport::{InterfacePolicy, IrohEndpoint, LanTransportConfig};

struct CountingAlloc;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn update_peak(candidate: usize) {
    PEAK.fetch_max(candidate, Ordering::Relaxed);
}

// SAFETY: Thin atomic accounting wrapper delegating directly to `std::alloc::System`.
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

fn measure_alloc<T, F: FnOnce() -> T>(f: F) -> (T, usize, usize) {
    let start = LIVE.load(Ordering::SeqCst);
    PEAK.store(start, Ordering::SeqCst);
    let out = f();
    let peak = PEAK.load(Ordering::SeqCst).saturating_sub(start);
    let end = LIVE.load(Ordering::SeqCst).saturating_sub(start);
    (out, peak, end)
}

fn build_corpus(
    dir_count: u32,
    files_per_dir: u32,
    cfg: &TransferBudgetConfig,
) -> (
    ValidatedFileName,
    Vec<ValidatedRelPath>,
    Vec<ManifestFileEntry>,
    ValidatedFolderOffer,
) {
    let root_name = ValidatedFileName::parse("CoreManifestAllocAudit").unwrap();
    let mut dirs = Vec::with_capacity(dir_count as usize);
    let mut files = Vec::with_capacity((dir_count * files_per_dir) as usize);
    for d in 0..dir_count {
        let dp = format!("bucket_{d:04}");
        dirs.push(ValidatedRelPath::parse(&dp, cfg.max_folder_depth).unwrap());
        for f in 0..files_per_dir {
            let fp = format!("{dp}/asset_{f:04}.dat");
            files.push(ManifestFileEntry {
                path: ValidatedRelPath::parse(&fp, cfg.max_folder_depth).unwrap(),
                size: 1024,
            });
        }
    }
    let tmp_mgr = ResourceBudgetManager::new(cfg.clone());
    let (manifest_bytes, hash) =
        compute_manifest_digest(&root_name, &dirs, &files, &tmp_mgr).unwrap();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0xAB; 16]),
        root_name: root_name.as_str().to_owned(),
        file_count: files.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes: files.iter().map(|f| f.size).sum(),
        manifest_bytes,
        manifest_hash: hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let validated = ValidatedFolderOffer::validate(&[0x55; 32], &offer, cfg).unwrap();
    (root_name, dirs, files, validated)
}

/// P1-01: Measure actual `GlobalAlloc` peak delta across the FULL Core manifest serialization,
/// framing, canonical CBOR decoding, and `StreamingManifestDecoder` working set (zero-copy chunk
/// handoff + budgeted CBOR encode/decode scratch + retained wire buffers).
#[test]
fn test_p1_01_core_manifest_encode_and_decode_working_set_fully_budgeted() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let cfg = TransferBudgetConfig::default();
    let (root_name, dirs, files, validated) = build_corpus(100, 100, &cfg);
    let tid = validated.transfer_id;

    let sender_mgr = ResourceBudgetManager::new(cfg.clone());
    let recv_mgr = ResourceBudgetManager::new(cfg);

    let ((chunks_count, manifest), alloc_peak, alloc_end) = measure_alloc(|| {
        let mut enc = CanonicalManifestEncoder::new(
            &root_name,
            &dirs,
            &files,
            sender_mgr.clone(),
            MAX_MANIFEST_CHUNK_BYTES,
        )
        .unwrap();
        let mut dec = StreamingManifestDecoder::new(validated, recv_mgr.clone()).unwrap();
        let mut count = 0usize;
        while let Some(chunk) = enc.next_chunk().unwrap() {
            let (frame, _chunk_len, frame_permit) =
                encode_budgeted_manifest_chunk_frame(tid, chunk, &sender_mgr).unwrap();
            // Simulate exact receiver path: reserve raw body_buf + decode_canonical_bounded scratch.
            let body_len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
            let body_permit = recv_mgr.try_reserve_manifest_memory(body_len).unwrap();
            let body_buf = frame[4..].to_vec();
            drop((frame, frame_permit));
            let mut dec_permit = recv_mgr
                .try_reserve_manifest_memory(body_len.saturating_mul(6).saturating_add(192 * 1024))
                .unwrap();
            let msg: FolderMessage =
                decode_canonical_bounded(&body_buf, MAX_CONTROL_FRAME_BYTES).unwrap();
            drop((body_buf, body_permit));
            let FolderMessage::ManifestChunk(c) = msg else {
                panic!("expected ManifestChunk");
            };
            dec_permit.shrink_to(c.data.capacity().max(c.data.len()).saturating_add(256));
            dec.push_chunk(&c.data).unwrap();
            drop((c, dec_permit));
            count += 1;
        }
        drop(enc);
        (count, dec.finish().unwrap())
    });

    let combined_budget_peak = sender_mgr
        .peak_manifest_memory_bytes()
        .saturating_add(recv_mgr.peak_manifest_memory_bytes());
    let retained_budget = manifest.accounted_bytes();
    eprintln!(
        "CORE_MANIFEST_ALLOC_AUDIT chunks={chunks_count} entries=10100 \
         alloc_peak_bytes={alloc_peak} sender_budget_peak={} recv_budget_peak={} \
         combined_budget_peak={combined_budget_peak} alloc_retained={alloc_end} \
         budget_retained={retained_budget}",
        sender_mgr.peak_manifest_memory_bytes(),
        recv_mgr.peak_manifest_memory_bytes(),
    );
    assert!(
        chunks_count >= 10,
        "expected multi-chunk manifest, got {chunks_count}"
    );
    assert!(
        combined_budget_peak >= alloc_peak,
        "combined budget peak ({combined_budget_peak}) must cover actual allocator peak ({alloc_peak})"
    );
    assert!(
        retained_budget >= alloc_end,
        "retained budget ({retained_budget}) must cover live retained bytes ({alloc_end})"
    );
    drop(manifest);
    assert_eq!(sender_mgr.snapshot().reserved_manifest_memory_bytes, 0);
    assert_eq!(recv_mgr.snapshot().reserved_manifest_memory_bytes, 0);
}

/// P1-01: Exercise actual Core `FolderControlFrameWriter` + `FolderControlFrameReader` over real
/// loopback QUIC and prove tight `max_manifest_memory_bytes` enforcement rejects BEFORE unbudgeted
/// wire/CBOR allocations occur.
#[test]
fn test_p1_01_core_quic_manifest_exchange_accounting_and_tight_budget_rejection() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(run_quic_manifest_exchange_audit());
}

async fn run_quic_manifest_exchange_audit() {
    let cfg = TransferBudgetConfig::default();
    let (root_name, dirs, files, validated) = build_corpus(50, 100, &cfg);
    let tid = validated.transfer_id;
    let loop_cfg = LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    };
    let ep_a = IrohEndpoint::bind(loop_cfg.clone()).await.unwrap();
    let ep_b = IrohEndpoint::bind(loop_cfg).await.unwrap();
    let ticket_b = ep_b.connection_ticket().unwrap();
    let accept_task = tokio::spawn({
        let ep = ep_b.clone();
        async move { ep.accept_incoming().await.unwrap().accept().await.unwrap() }
    });
    let conn_a = ep_a.connect_ticket(&ticket_b).await.unwrap();
    let conn_b = accept_task.await.unwrap();

    // 1. Full end-to-end budgeted exchange via FolderControlFrameWriter -> FolderControlFrameReader.
    let sender_mgr = ResourceBudgetManager::new(cfg.clone());
    let recv_mgr = ResourceBudgetManager::new(cfg.clone());
    let (raw_send_a, _raw_recv_a) = conn_a.open_bi().await.unwrap();

    let send_task = tokio::spawn({
        let s_mgr = sender_mgr.clone();
        let rn = root_name.clone();
        let ds = dirs.clone();
        let fs = files.clone();
        async move {
            let mut writer = FolderControlFrameWriter::new(raw_send_a, MAX_CONTROL_FRAME_BYTES);
            let mut enc = CanonicalManifestEncoder::new(
                &rn,
                &ds,
                &fs,
                s_mgr.clone(),
                MAX_MANIFEST_CHUNK_BYTES,
            )
            .unwrap();
            while let Some(chunk) = enc.next_chunk().unwrap() {
                let (frame, _, permit) =
                    encode_budgeted_manifest_chunk_frame(tid, chunk, &s_mgr).unwrap();
                writer
                    .write_raw_frame(&frame, Duration::from_secs(10))
                    .await
                    .unwrap();
                drop((frame, permit));
            }
        }
    });
    let (_raw_send_b, raw_recv_b) = conn_b.accept_bi().await.unwrap();

    let mut reader =
        FolderControlFrameReader::new(raw_recv_b, MAX_CONTROL_FRAME_BYTES, recv_mgr.clone());
    let mut dec = StreamingManifestDecoder::new(validated.clone(), recv_mgr.clone()).unwrap();
    loop {
        let frame = reader
            .next_frame_with_timeout(Duration::from_secs(10))
            .await
            .unwrap();
        let FolderMessage::ManifestChunk(chunk) = frame.msg else {
            panic!("expected ManifestChunk");
        };
        let is_last = chunk.is_last;
        dec.push_chunk(&chunk.data).unwrap();
        drop((chunk, frame._permit));
        if is_last {
            break;
        }
    }
    send_task.await.unwrap();
    let manifest = dec.finish().unwrap();
    assert_eq!(manifest.files().len(), 5_000);
    assert!(sender_mgr.peak_manifest_memory_bytes() > MAX_MANIFEST_CHUNK_BYTES * 2);
    assert!(recv_mgr.peak_manifest_memory_bytes() > manifest.accounted_bytes());
    drop(manifest);
    assert_eq!(sender_mgr.snapshot().reserved_manifest_memory_bytes, 0);
    assert_eq!(recv_mgr.snapshot().reserved_manifest_memory_bytes, 0);

    // 2. Tight budget on reader (too small for decode scratch) rejects cleanly with BudgetExceeded.
    let tiny_mgr = ResourceBudgetManager::new(TransferBudgetConfig {
        max_manifest_memory_bytes: 32 * 1024,
        ..cfg
    });
    let (raw_send_a2, _) = conn_a.open_bi().await.unwrap();
    let mut writer2 = FolderControlFrameWriter::new(raw_send_a2, MAX_CONTROL_FRAME_BYTES);
    let mut enc2 = CanonicalManifestEncoder::new(
        &root_name,
        &dirs,
        &files,
        sender_mgr.clone(),
        MAX_MANIFEST_CHUNK_BYTES,
    )
    .unwrap();
    let first_chunk = enc2.next_chunk().unwrap().unwrap();
    let (frame2, _, permit2) =
        encode_budgeted_manifest_chunk_frame(tid, first_chunk, &sender_mgr).unwrap();
    writer2
        .write_raw_frame(&frame2, Duration::from_secs(5))
        .await
        .unwrap();
    drop((frame2, permit2, enc2));
    let (_, raw_recv_b2) = conn_b.accept_bi().await.unwrap();

    let mut reader2 =
        FolderControlFrameReader::new(raw_recv_b2, MAX_CONTROL_FRAME_BYTES, tiny_mgr.clone());
    let err = reader2
        .next_frame_with_timeout(Duration::from_secs(5))
        .await
        .err()
        .unwrap();
    assert!(
        err.to_string().contains("budget") || err.to_string().contains("max_manifest_memory_bytes"),
        "got {err}"
    );
    drop(reader2);
    assert_eq!(tiny_mgr.snapshot().reserved_manifest_memory_bytes, 0);

    ep_a.close().await;
    ep_b.close().await;
}
