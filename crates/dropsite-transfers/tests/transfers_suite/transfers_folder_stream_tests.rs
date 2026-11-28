use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, MAX_MANIFEST_CHUNK_BYTES, PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    BlockingIoTracker, BudgetedFolderManifest, CanonicalManifestEncoder, ConfinedReceiveRoot,
    FinalizeOutcome, FolderSendProgress, MockFreeSpaceProvider, RECEIVER_STREAM_BUFFER_BYTES,
    ResourceBudgetManager, SENDER_STREAM_BUFFER_BYTES, ScannedFolderPlan, StreamIoFaultHooks,
    StreamingManifestDecoder, TransferBudgetConfig, TransferDataSink, TransferDataSource,
    TransferError, ValidatedFolderOffer, finalize_folder_durable, stream_recv_folder_verified,
    stream_send_folder_verified,
};

struct VecSink {
    buf: Vec<u8>,
    finished: bool,
}

impl TransferDataSink for VecSink {
    async fn write_all(&mut self, data: &[u8]) -> Result<(), TransferError> {
        self.buf.extend_from_slice(data);
        Ok(())
    }
    fn finish(&mut self) -> Result<(), TransferError> {
        self.finished = true;
        Ok(())
    }
}

struct ChunkedSource {
    data: Vec<u8>,
    pos: usize,
    chunk_size: usize,
}

impl TransferDataSource for ChunkedSource {
    async fn read(&mut self, dst: &mut [u8]) -> Result<Option<usize>, TransferError> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let n = (self.data.len() - self.pos)
            .min(dst.len())
            .min(self.chunk_size);
        dst[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(Some(n))
    }
}

fn decode_plan_manifest(
    plan: &ScannedFolderPlan,
    transfer_id: TransferId,
    budgets: &ResourceBudgetManager,
) -> BudgetedFolderManifest {
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id,
        root_name: plan.root_name().as_str().to_owned(),
        file_count: plan.files().len() as u64,
        dir_count: plan.dirs().len() as u64,
        total_bytes: plan.total_bytes(),
        manifest_bytes: plan.manifest_bytes(),
        manifest_hash: plan.manifest_hash(),
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let val = ValidatedFolderOffer::validate(&[0xAB; 32], &offer, budgets.config()).unwrap();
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
    dec.finish().unwrap()
}

#[tokio::test]
async fn test_shared_bao_folder_streaming_all_size_boundaries_and_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("BoundaryPack");
    fs::create_dir_all(src.join("empty_sub")).unwrap();
    fs::create_dir_all(src.join("nested/deep")).unwrap();

    // Mandatory Bao boundary sizes: 0, 1, 16_383, 16_384 (EmptyOutboard), 16_385 & 80_000 (DiskBackedOutboard).
    let cases: &[(&str, Vec<u8>)] = &[
        ("f0_empty.bin", vec![]),
        ("f1_one.bin", vec![0x42]),
        ("nested/f2_16383.bin", vec![0x11; 16_383]),
        ("nested/f3_16384.bin", vec![0x22; 16_384]),
        ("nested/deep/f4_16385.bin", vec![0x33; 16_385]),
        (
            "nested/deep/f5_80000.bin",
            (0..80_000usize).map(|i| (i % 251) as u8).collect(),
        ),
    ];
    for (rel, data) in cases {
        fs::write(src.join(rel), data).unwrap();
    }

    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = Arc::new(AtomicBool::new(false));
    let plan = Arc::new(ScannedFolderPlan::scan(&src, budgets.clone(), &cancel).unwrap());
    let tid = TransferId([0x77; 16]);
    let manifest = decode_plan_manifest(&plan, tid, &budgets);

    let mut sink = VecSink {
        buf: Vec::new(),
        finished: false,
    };
    let send_prog = FolderSendProgress::default();
    let payload_sent = send_prog.payload_bytes_sent.clone();
    let audited = send_prog.entries_audited.clone();
    let fs_oracle = Arc::new(MockFreeSpaceProvider::with_inodes(10_000_000_000, 100_000));
    let send_tree_root = stream_send_folder_verified(
        plan.clone(),
        tid,
        &mut sink,
        budgets.clone(),
        fs_oracle,
        None,
        budgets
            .try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES)
            .unwrap(),
        cancel.clone(),
        send_prog,
        BlockingIoTracker::new(),
        StreamIoFaultHooks::default(),
    )
    .await
    .unwrap();
    assert!(sink.finished);
    // Logical payload progress excludes wire headers & Bao parent hashes (`P1-07`).
    assert_eq!(payload_sent.load(Ordering::Relaxed), plan.total_bytes());
    assert!(sink.buf.len() as u64 > plan.total_bytes());
    assert_eq!(
        audited.load(Ordering::Relaxed),
        (plan.dirs().len() + plan.files().len()) as u64
    );

    // Receive via tiny fragmented 37-byte reads to stress header & Bao boundaries across slab refills.
    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let staged = Arc::new(
        root.create_staged_folder_transfer(
            "0123456789abcdef0123456789abcdef",
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap(),
    );
    let mut dirs_created = 0u64;
    staged
        .create_manifest_dirs(&manifest, &budgets, &cancel, |n| dirs_created = n)
        .unwrap();
    assert_eq!(dirs_created, manifest.dirs().len() as u64);

    let mut source = ChunkedSource {
        data: sink.buf.clone(),
        pos: 0,
        chunk_size: 37,
    };
    let payload_recvd = Arc::new(AtomicU64::new(0));
    let recv_res = stream_recv_folder_verified(
        &mut source,
        tid,
        &manifest,
        staged.clone(),
        budgets.clone(),
        budgets
            .try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES)
            .unwrap(),
        cancel.clone(),
        payload_recvd.clone(),
        BlockingIoTracker::new(),
        StreamIoFaultHooks::default(),
    )
    .await
    .unwrap();
    assert_eq!(recv_res.tree_root, send_tree_root);
    assert_eq!(payload_recvd.load(Ordering::Relaxed), plan.total_bytes());

    let staged = Arc::try_unwrap(staged).ok().unwrap();
    let mut dirs_synced = 0u64;
    let fin = finalize_folder_durable(
        &root,
        staged,
        &manifest,
        recv_res.tree_root,
        &recv_res.file_roots,
        recv_res.files_durability,
        &budgets,
        &cancel,
        |n| dirs_synced = n,
    )
    .unwrap();
    assert_eq!(dirs_synced, manifest.dirs().len() as u64 + 1);
    match fin {
        FinalizeOutcome::DurablyCompleted {
            final_name,
            cleanup_error,
            ..
        } => {
            assert_eq!(final_name, "BoundaryPack");
            assert!(cleanup_error.is_none());
        }
        other => panic!("expected DurablyCompleted, got {other:?}"),
    }
    assert!(recv_dir.join("BoundaryPack/empty_sub").is_dir());
    for (rel, data) in cases {
        assert_eq!(
            fs::read(recv_dir.join("BoundaryPack").join(rel)).unwrap(),
            *data
        );
    }

    // Trailing garbage byte after final file MUST be rejected by verify_clean_eof().
    let staged_trail = Arc::new(
        root.create_staged_folder_transfer(
            "fedcba9876543210fedcba9876543210",
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap(),
    );
    staged_trail
        .create_manifest_dirs(&manifest, &budgets, &cancel, |_| {})
        .unwrap();
    let mut bad_wire = sink.buf.clone();
    bad_wire.push(0xFF);
    let mut bad_src = ChunkedSource {
        data: bad_wire,
        pos: 0,
        chunk_size: 4096,
    };
    let res_trail = stream_recv_folder_verified(
        &mut bad_src,
        tid,
        &manifest,
        staged_trail.clone(),
        budgets.clone(),
        budgets
            .try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES)
            .unwrap(),
        cancel.clone(),
        Arc::new(AtomicU64::new(0)),
        BlockingIoTracker::new(),
        StreamIoFaultHooks::default(),
    )
    .await;
    assert!(matches!(
        res_trail,
        Err(TransferError::IntegrityMismatch(_))
    ));
    Arc::try_unwrap(staged_trail)
        .ok()
        .unwrap()
        .cleanup(&root)
        .unwrap();

    // Tampered byte in payload MUST be rejected by Bao leaf verification.
    let staged_tamper = Arc::new(
        root.create_staged_folder_transfer(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap(),
    );
    staged_tamper
        .create_manifest_dirs(&manifest, &budgets, &cancel, |_| {})
        .unwrap();
    let mut tampered = sink.buf;
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x5A;
    let mut tamper_src = ChunkedSource {
        data: tampered,
        pos: 0,
        chunk_size: 4096,
    };
    let res_tamper = stream_recv_folder_verified(
        &mut tamper_src,
        tid,
        &manifest,
        staged_tamper.clone(),
        budgets.clone(),
        budgets
            .try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES)
            .unwrap(),
        cancel,
        Arc::new(AtomicU64::new(0)),
        BlockingIoTracker::new(),
        StreamIoFaultHooks::default(),
    )
    .await;
    assert!(matches!(
        res_tamper,
        Err(TransferError::IntegrityMismatch(_))
    ));
    Arc::try_unwrap(staged_tamper)
        .ok()
        .unwrap()
        .cleanup(&root)
        .unwrap();

    drop(manifest);
    drop(plan);
    assert_eq!(budgets.snapshot().active_open_files, 0);
    assert_eq!(budgets.snapshot().reserved_buffer_bytes, 0);
    assert_eq!(budgets.snapshot().reserved_manifest_memory_bytes, 0);
}
