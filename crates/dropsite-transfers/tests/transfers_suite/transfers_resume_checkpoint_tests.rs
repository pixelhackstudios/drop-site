use std::io::{Cursor, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};

use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::{CreateOutboard, decode_ranges, encode_ranges_validated};
use bao_tree::{BaoTree, ChunkRanges};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId, MissingFileRange};
use dropsite_transfers::{
    BlockingIoTracker, BudgetSnapshot, ConfinedReceiveRoot, DiskBackedOutboard, PinnedSourceFile,
    RecoveryOutcome, ResourceBudgetManager, SENDER_PREP_BUFFER_BYTES, SENDER_STREAM_BUFFER_BYTES,
    SenderResumeRecord, SenderResumeStore, TransferBudgetConfig, TransferDataSink, TransferError,
    claim_retained_single_file_resume, initialize_single_file_resume,
    load_single_file_resume_checkpoint, persist_single_file_resume_checkpoint,
    recover_all_finalizing_with_budgets, stream_send_resume_verified,
    verify_single_file_resume_checkpoint,
};

pub(super) struct EncodedSink(pub(super) Vec<u8>);

impl TransferDataSink for EncodedSink {
    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), TransferError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn finish(&mut self) -> Result<(), TransferError> {
        Ok(())
    }
}

#[tokio::test]
async fn sender_resume_stream_sends_only_requested_authenticated_groups() {
    let temp = tempfile::tempdir().unwrap();
    let source_path = temp.path().join("source.bin");
    let data: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    std::fs::write(&source_path, &data).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let pinned =
        PinnedSourceFile::open(&source_path, budgets.try_acquire_open_file().unwrap()).unwrap();
    let outboard = DiskBackedOutboard::build(
        &pinned,
        &source_path,
        &AtomicBool::new(false),
        &AtomicU64::new(0),
        None,
        budgets.try_acquire_open_file().unwrap(),
        budgets.try_acquire_open_file().unwrap(),
        budgets
            .try_reserve_buffer_bytes(SENDER_PREP_BUFFER_BYTES)
            .unwrap(),
        budgets.try_acquire_hash_worker().unwrap(),
    )
    .unwrap();
    let commitment = FileResumeCommitment {
        id: FileResumeId([4; 16]),
        sender: LocalIdentity::generate("sender").unwrap().device_id(),
        receiver: LocalIdentity::generate("receiver").unwrap().device_id(),
        file_name: "source.bin".into(),
        total_bytes: data.len() as u64,
        bao_root: outboard.root(),
    };
    let ranges = [MissingFileRange {
        start: 16 * 1024,
        end: 32 * 1024,
    }];
    let mut sink = EncodedSink(Vec::new());
    stream_send_resume_verified(
        &pinned,
        &source_path,
        outboard,
        &commitment,
        &ranges,
        &mut sink,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
        budgets.try_acquire_open_file().unwrap(),
        budgets
            .try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES)
            .unwrap(),
        BlockingIoTracker::new(),
    )
    .await
    .unwrap();
    assert!(sink.0.len() < data.len());
    let tree = BaoTree::new(data.len() as u64, dropsite_transfers::BAO_BLOCK_SIZE);
    let requested = ChunkRanges::from(
        bao_tree::ChunkNum::full_chunks(ranges[0].start)..bao_tree::ChunkNum::chunks(ranges[0].end),
    );
    let target = tempfile::tempfile().unwrap();
    let proof = PreOrderOutboard {
        tree,
        data: tempfile::tempfile().unwrap(),
        root: blake3::Hash::from(commitment.bao_root),
    };
    decode_ranges(
        Cursor::new(sink.0),
        &requested,
        target.try_clone().unwrap(),
        proof,
    )
    .unwrap();
    use std::io::{Read, Seek, SeekFrom};
    let mut target = target;
    target.seek(SeekFrom::Start(ranges[0].start)).unwrap();
    let mut actual = vec![0; 16 * 1024];
    target.read_exact(&mut actual).unwrap();
    assert_eq!(actual, data[16 * 1024..32 * 1024]);
}

#[test]
fn empty_resume_requires_the_committed_empty_bao_root() {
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
    let key = "00112233445566778899aabbccddeeff";
    let staged = root
        .create_staged_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let record = dropsite_transfers::SingleFileResumeCheckpoint {
        staging_key: key.into(),
        commitment: FileResumeCommitment {
            id: FileResumeId([3; 16]),
            sender: sender.device_id(),
            receiver: receiver.device_id(),
            file_name: "empty.bin".into(),
            total_bytes: 0,
            bao_root: [0x42; 32],
        },
        peer_trust_generation: trust
            .trust_generation(&sender.device_id())
            .unwrap()
            .unwrap(),
        checkpointed_prefix: 0,
        accepted_at_unix: 1,
    };
    let _proof = initialize_single_file_resume(
        &staged,
        &record,
        budgets.try_acquire_open_file().unwrap(),
        &budgets,
    )
    .unwrap();
    assert!(verify_single_file_resume_checkpoint(&staged.transfer_dir, &record, &budgets).is_err());
}

#[test]
fn resume_checkpoint_reopens_and_revalidates_retained_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let receive_dir = temp.path().join("receive");
    let profile = temp.path().join("profile");
    let root = ConfinedReceiveRoot::open(&receive_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let sender = LocalIdentity::generate("sender").unwrap();
    let receiver = LocalIdentity::generate("receiver").unwrap();
    let trust = FileTrustStore::open(profile.join("trust.cbor")).unwrap();
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: sender.device_id(),
            user_id: sender.user_id(),
            device_label: "sender".into(),
            trusted_at_unix: 1,
        })
        .unwrap();

    let data = vec![0x71u8; 64 * 1024];
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&data).unwrap();
    use std::io::{Seek, SeekFrom};
    source.seek(SeekFrom::Start(0)).unwrap();
    let source_outboard = tempfile::tempfile().unwrap();
    let tree = BaoTree::new(data.len() as u64, dropsite_transfers::BAO_BLOCK_SIZE);
    let mut prepared = PreOrderOutboard {
        tree,
        data: source_outboard,
        root: blake3::hash(&[]),
    };
    prepared.init_from(&source).unwrap();
    let key = "00112233445566778899aabbccddeeff";
    let staged = root
        .create_staged_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let record = dropsite_transfers::SingleFileResumeCheckpoint {
        staging_key: key.into(),
        commitment: FileResumeCommitment {
            id: FileResumeId([3; 16]),
            sender: sender.device_id(),
            receiver: receiver.device_id(),
            file_name: "retained.bin".into(),
            total_bytes: data.len() as u64,
            bao_root: *prepared.root.as_bytes(),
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
    let mut response = Vec::new();
    encode_ranges_validated(&source, &prepared, &ChunkRanges::all(), &mut response).unwrap();
    decode_ranges(
        Cursor::new(response),
        &ChunkRanges::all(),
        staged.payload_file.try_clone().unwrap(),
        PreOrderOutboard {
            tree,
            data: proof.try_clone().unwrap(),
            root: prepared.root,
        },
    )
    .unwrap();
    let mut checkpoint = record.clone();
    checkpoint.checkpointed_prefix = 32 * 1024;
    persist_single_file_resume_checkpoint(
        &staged.transfer_dir,
        &staged.payload_file,
        &proof,
        &checkpoint,
        &budgets,
    )
    .unwrap();
    drop((staged, proof));

    let report = recover_all_finalizing_with_budgets(&root, &budgets).unwrap();
    assert_eq!(
        report.outcomes,
        vec![(key.into(), RecoveryOutcome::RetainedSingleFileResume)]
    );
    let claim = claim_retained_single_file_resume(&root, key, &budgets).unwrap();
    assert_eq!(claim.record, checkpoint);
    assert!(claim_retained_single_file_resume(&root, key, &budgets).is_err());
    assert_eq!(
        budgets.snapshot().retained_staging_bytes,
        dropsite_transfers::resume_staging_charge(data.len() as u64).unwrap()
    );
    let active = claim
        .into_active(&budgets)
        .ok()
        .expect("activate verified claim");
    assert_eq!(active.record, checkpoint);
    assert_eq!(budgets.snapshot().retained_staging_bytes, 0);
    assert_eq!(
        budgets.snapshot().reserved_staging_bytes,
        dropsite_transfers::resume_staging_charge(data.len() as u64).unwrap()
    );
    drop(active);
    assert_eq!(budgets.snapshot(), BudgetSnapshot::default());

    let transfer_dir = root.staging_dir().open_dir(key).unwrap();
    let recovered = load_single_file_resume_checkpoint(&transfer_dir, &budgets).unwrap();
    assert_eq!(recovered, checkpoint);
    assert_eq!(
        verify_single_file_resume_checkpoint(&transfer_dir, &recovered, &budgets).unwrap(),
        vec![MissingFileRange {
            start: 32 * 1024,
            end: 64 * 1024,
        }]
    );
    let payload_path = receive_dir
        .join(".dropsite-staging")
        .join(key)
        .join("payload.part");
    let mut payload = std::fs::OpenOptions::new()
        .write(true)
        .open(payload_path)
        .unwrap();
    payload.seek(SeekFrom::Start(16 * 1024)).unwrap();
    payload.write_all(&[0x99]).unwrap();
    payload.sync_data().unwrap();
    assert_eq!(
        verify_single_file_resume_checkpoint(&transfer_dir, &recovered, &budgets).unwrap(),
        vec![MissingFileRange {
            start: 16 * 1024,
            end: 64 * 1024,
        }]
    );
}

#[test]
fn sender_resume_record_is_confined_durable_and_rejects_duplicate_id() {
    let profile = tempfile::tempdir().unwrap();
    let trust = FileTrustStore::open(profile.path().join("trust.cbor")).unwrap();
    let receiver = LocalIdentity::generate("receiver").unwrap();
    let sender = LocalIdentity::generate("sender").unwrap();
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: receiver.device_id(),
            user_id: receiver.user_id(),
            device_label: "receiver".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let record = SenderResumeRecord {
        commitment: FileResumeCommitment {
            id: FileResumeId([0x42; 16]),
            sender: sender.device_id(),
            receiver: receiver.device_id(),
            file_name: "source.bin".into(),
            total_bytes: 1024,
            bao_root: [9; 32],
        },
        receiver_trust_generation: trust
            .trust_generation(&receiver.device_id())
            .unwrap()
            .unwrap(),
        source_path: profile.path().join("source.bin"),
        accepted_at_unix: 1,
    };
    let store = SenderResumeStore::open(profile.path()).unwrap();
    store.create(&record).unwrap();
    assert!(store.create(&record).is_err());
    drop(store);
    let reopened = SenderResumeStore::open(profile.path()).unwrap();
    assert_eq!(
        reopened.read(record.commitment.id).unwrap(),
        Some(record.clone())
    );
    let mut second = record.clone();
    second.commitment.id = FileResumeId([0x43; 16]);
    reopened.create(&second).unwrap();
    let independently_opened = SenderResumeStore::open(profile.path()).unwrap();
    let mut third = record.clone();
    third.commitment.id = FileResumeId([0x44; 16]);
    // Retention exhaustion is distinct from a general budget failure so a
    // new transfer can fall back to an ordinary one (D4).
    assert!(matches!(
        independently_opened.create(&third),
        Err(TransferError::ResumeCapacityExhausted(_))
    ));
    assert!(reopened.read(third.commitment.id).unwrap().is_none());
    reopened.remove(second.commitment.id).unwrap();
    independently_opened.create(&third).unwrap();
    independently_opened.remove(third.commitment.id).unwrap();
    reopened.remove(record.commitment.id).unwrap();
    assert_eq!(reopened.read(record.commitment.id).unwrap(), None);

    for index in 0..8 {
        let mut row = record.clone();
        row.commitment.id = FileResumeId([index; 16]);
        row.commitment.receiver = LocalIdentity::generate("another peer").unwrap().device_id();
        reopened.create(&row).unwrap();
    }
    assert!(matches!(
        independently_opened.create(&record),
        Err(TransferError::ResumeCapacityExhausted(_))
    ));
}
