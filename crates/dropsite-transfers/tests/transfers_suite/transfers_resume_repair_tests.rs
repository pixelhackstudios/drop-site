use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};

use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::{CreateOutboard, encode_ranges_validated};
use bao_tree::{BaoTree, ChunkRanges};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId, MissingFileRange};
use dropsite_transfers::{
    BlockingIoTracker, ConfinedReceiveRoot, ResourceBudgetManager, TransferBudgetConfig,
    TransferDataSource, TransferError, claim_retained_single_file_resume,
    initialize_single_file_resume, stream_recv_resume_verified,
    verify_single_file_resume_checkpoint,
};

pub(super) struct EncodedSource {
    pub(super) bytes: Vec<u8>,
    pub(super) offset: usize,
}

impl TransferDataSource for EncodedSource {
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransferError> {
        if self.offset == self.bytes.len() {
            return Ok(None);
        }
        let len = buf.len().min(self.bytes.len() - self.offset);
        buf[..len].copy_from_slice(&self.bytes[self.offset..self.offset + len]);
        self.offset += len;
        Ok(Some(len))
    }
}

#[tokio::test]
async fn interrupted_bao_stream_preserves_only_synced_checkpointed_payload() {
    let temp = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(&temp.path().join("receive")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let sender = LocalIdentity::generate("sender").unwrap();
    let receiver = LocalIdentity::generate("receiver").unwrap();
    let trust = FileTrustStore::open(temp.path().join("trust.cbor")).unwrap();
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: sender.device_id(),
            user_id: sender.user_id(),
            device_label: "sender".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let data = vec![0x71u8; 8 * 1024 * 1024];
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&data).unwrap();
    use std::io::{Seek, SeekFrom};
    source.seek(SeekFrom::Start(0)).unwrap();
    let tree = BaoTree::new(data.len() as u64, dropsite_transfers::BAO_BLOCK_SIZE);
    let mut outboard = PreOrderOutboard {
        tree,
        data: tempfile::tempfile().unwrap(),
        root: blake3::hash(&[]),
    };
    outboard.init_from(&source).unwrap();
    let key = "00112233445566778899aabbccddeeff";
    let staged = root
        .create_staged_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let mut record = dropsite_transfers::SingleFileResumeCheckpoint {
        staging_key: key.into(),
        commitment: FileResumeCommitment {
            id: FileResumeId([3; 16]),
            sender: sender.device_id(),
            receiver: receiver.device_id(),
            file_name: "retained.bin".into(),
            total_bytes: data.len() as u64,
            bao_root: *outboard.root.as_bytes(),
        },
        peer_trust_generation: trust
            .trust_generation(&sender.device_id())
            .unwrap()
            .unwrap(),
        checkpointed_prefix: 0,
        accepted_at_unix: 1,
    };
    let proof = initialize_single_file_resume(
        &staged,
        &record,
        budgets.try_acquire_open_file().unwrap(),
        &budgets,
    )
    .unwrap();
    let mut encoded = Vec::new();
    encode_ranges_validated(&source, &outboard, &ChunkRanges::all(), &mut encoded).unwrap();
    // Deliberately cut the response after the first durable 4 MiB batch.
    encoded.truncate(encoded.len() / 2 + 128 * 1024);
    let mut incoming = EncodedSource {
        bytes: encoded,
        offset: 0,
    };
    let result = stream_recv_resume_verified(
        &mut incoming,
        &staged,
        &proof,
        &mut record,
        &[MissingFileRange {
            start: 0,
            end: data.len() as u64,
        }],
        &budgets,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
        BlockingIoTracker::new(),
    )
    .await;
    assert!(matches!(result, Err(TransferError::ResumeInterrupted)));
    assert_eq!(record.checkpointed_prefix, 4 * 1024 * 1024);
    drop(proof);
    let storage = budgets
        .try_reserve_staging_bytes(
            dropsite_transfers::resume_staging_charge(record.commitment.total_bytes).unwrap(),
        )
        .unwrap();
    let retained = dropsite_transfers::RetainedResumeClaim::retain_live(
        staged,
        record,
        budgets.try_acquire_open_file().unwrap(),
        storage,
    );
    assert!(
        claim_retained_single_file_resume(&root, key, &budgets).is_err(),
        "the same stage cannot be claimed while retained"
    );
    assert_eq!(
        budgets.snapshot().reserved_staging_bytes,
        dropsite_transfers::resume_staging_charge(data.len() as u64).unwrap()
    );
    drop(retained);

    let restarted_budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let mut active = claim_retained_single_file_resume(&root, key, &restarted_budgets)
        .unwrap()
        .into_active(&restarted_budgets)
        .ok()
        .expect("activate verified claim");
    let missing = verify_single_file_resume_checkpoint(
        &active.staged.transfer_dir,
        &active.record,
        &restarted_budgets,
    )
    .unwrap();
    assert_eq!(
        missing,
        [MissingFileRange {
            start: 4 * 1024 * 1024,
            end: data.len() as u64,
        }]
    );
    let requested = ChunkRanges::from(
        bao_tree::ChunkNum::full_chunks(missing[0].start)
            ..bao_tree::ChunkNum::chunks(missing[0].end),
    );
    let mut repair = EncodedSource {
        bytes: Vec::new(),
        offset: 0,
    };
    encode_ranges_validated(&source, &outboard, &requested, &mut repair.bytes).unwrap();
    let repaired_bytes = Arc::new(AtomicU64::new(0));
    stream_recv_resume_verified(
        &mut repair,
        &active.staged,
        &active.proof,
        &mut active.record,
        &missing,
        &restarted_budgets,
        Arc::new(AtomicBool::new(false)),
        repaired_bytes.clone(),
        BlockingIoTracker::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        repaired_bytes.load(std::sync::atomic::Ordering::Relaxed),
        4 * 1024 * 1024
    );
    assert!(
        verify_single_file_resume_checkpoint(
            &active.staged.transfer_dir,
            &active.record,
            &restarted_budgets,
        )
        .unwrap()
        .is_empty()
    );
    use std::io::Read;
    let mut actual = Vec::new();
    active.staged.payload_file.seek(SeekFrom::Start(0)).unwrap();
    active.staged.payload_file.read_to_end(&mut actual).unwrap();
    assert_eq!(actual, data);
}
