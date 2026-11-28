use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FileStreamHeader, FolderDataHeader, FolderOffer,
    MAX_FILE_STREAM_HEADER_BYTES, MAX_FOLDER_DATA_HEADER_BYTES, MAX_MANIFEST_CHUNK_BYTES,
    PROTOCOL_VERSION_V2, TransferId, encode_cde_bounded,
};
use dropsite_transfers::{
    BlockingIoTracker, CanonicalManifestEncoder, ConfinedReceiveRoot, FolderSendProgress,
    ManifestFileEntry, MockFreeSpaceProvider, RECEIVER_STREAM_BUFFER_BYTES, ResourceBudgetManager,
    SENDER_STREAM_BUFFER_BYTES, ScannedFolderPlan, StreamIoFaultHooks, StreamingManifestDecoder,
    TransferBudgetConfig, TransferDataSink, TransferDataSource, TransferError, ValidatedFileName,
    ValidatedFolderOffer, ValidatedRelPath, compute_manifest_digest, stream_recv_folder_verified,
    stream_send_folder_verified,
};

struct BufSource {
    data: Vec<u8>,
    pos: usize,
}
impl TransferDataSource for BufSource {
    async fn read(&mut self, dst: &mut [u8]) -> Result<Option<usize>, TransferError> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let n = (self.data.len() - self.pos).min(dst.len());
        dst[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(Some(n))
    }
}

struct ProgressObservingSink {
    progress: Arc<AtomicU64>,
    observed: Vec<u64>,
}
impl TransferDataSink for ProgressObservingSink {
    async fn write_all(&mut self, _buf: &[u8]) -> Result<(), TransferError> {
        self.observed.push(self.progress.load(Ordering::Relaxed));
        Ok(())
    }
    fn finish(&mut self) -> Result<(), TransferError> {
        Ok(())
    }
}

#[tokio::test]
async fn test_p2_zero_byte_tampered_root_and_large_file_intermediate_progress() {
    let tmp = tempfile::tempdir().unwrap();
    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cfg = budgets.config().clone();
    let cancel = Arc::new(AtomicBool::new(false));

    // 1. Zero-byte file with wrong advertised bao_root MUST be rejected.
    let root_name = ValidatedFileName::parse("ZeroCheck").unwrap();
    let files = vec![ManifestFileEntry {
        path: ValidatedRelPath::parse("empty.bin", cfg.max_folder_depth).unwrap(),
        size: 0,
    }];
    let (m_bytes, m_hash) = compute_manifest_digest(&root_name, &[], &files, &budgets).unwrap();
    let tid = TransferId([0x55; 16]);
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: tid,
        root_name: "ZeroCheck".into(),
        file_count: 1,
        dir_count: 0,
        total_bytes: 0,
        manifest_bytes: m_bytes,
        manifest_hash: m_hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let val = ValidatedFolderOffer::validate(&[0x56; 32], &offer, &cfg).unwrap();
    let mut dec = StreamingManifestDecoder::new(val, budgets.clone()).unwrap();
    let mut enc = CanonicalManifestEncoder::new(
        &root_name,
        &[],
        &files,
        budgets.clone(),
        MAX_MANIFEST_CHUNK_BYTES,
    )
    .unwrap();
    while let Some(c) = enc.next_chunk().unwrap() {
        dec.push_chunk(c.data()).unwrap();
    }
    let manifest = dec.finish().unwrap();

    let mut wire = Vec::new();
    let dh = encode_cde_bounded(
        &FolderDataHeader {
            version: PROTOCOL_VERSION_V2,
            transfer_id: tid,
        },
        MAX_FOLDER_DATA_HEADER_BYTES,
    )
    .unwrap();
    wire.extend_from_slice(&(dh.len() as u32).to_be_bytes());
    wire.extend_from_slice(&dh);
    let fh = encode_cde_bounded(
        &FileStreamHeader {
            entry_index: 0,
            size: 0,
            bao_root: [0xEE; 32],
        },
        MAX_FILE_STREAM_HEADER_BYTES,
    )
    .unwrap();
    wire.extend_from_slice(&(fh.len() as u32).to_be_bytes());
    wire.extend_from_slice(&fh);

    let staged = Arc::new(
        root.create_staged_folder_transfer(
            "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap(),
    );
    let mut src = BufSource { data: wire, pos: 0 };
    let res = stream_recv_folder_verified(
        &mut src,
        tid,
        &manifest,
        staged.clone(),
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
    Arc::try_unwrap(staged)
        .ok()
        .unwrap()
        .cleanup(&root)
        .unwrap();
    assert!(matches!(res, Err(TransferError::IntegrityMismatch(_))));

    // 2. Large individual file (1 MiB) emits intermediate logical payload progress BEFORE completion.
    let src_dir = tmp.path().join("BigFile");
    fs::create_dir_all(&src_dir).unwrap();
    let big_len = 1024 * 1024usize;
    fs::write(src_dir.join("large.bin"), vec![0xAB; big_len]).unwrap();
    let plan = Arc::new(ScannedFolderPlan::scan(&src_dir, budgets.clone(), &cancel).unwrap());
    let prog = FolderSendProgress::default();
    let mut obs_sink = ProgressObservingSink {
        progress: prog.payload_bytes_sent.clone(),
        observed: Vec::new(),
    };
    let _ = stream_send_folder_verified(
        plan,
        tid,
        &mut obs_sink,
        budgets.clone(),
        Arc::new(MockFreeSpaceProvider::with_inodes(10_000_000_000, 100_000)),
        None,
        budgets
            .try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES)
            .unwrap(),
        cancel,
        prog,
        BlockingIoTracker::new(),
        StreamIoFaultHooks::default(),
    )
    .await
    .unwrap();
    assert!(
        obs_sink
            .observed
            .iter()
            .any(|&v| v > 0 && v < big_len as u64),
        "expected intermediate logical payload progress in (0..{big_len}), observed {:?}",
        obs_sink.observed
    );
}
