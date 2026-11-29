//! Checkpoint policy on a stalled stream (owner decision D3): authenticated
//! data pending when the stream stops must be checkpointed by the two-second
//! trigger, not only when another leaf arrives.

use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;

use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::{CreateOutboard, encode_ranges_validated};
use bao_tree::{BaoTree, ChunkRanges};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId, MissingFileRange};
use dropsite_transfers::{
    BlockingIoTracker, CHECKPOINT_MAX_AGE, ConfinedReceiveRoot, ResourceBudgetManager,
    TransferBudgetConfig, TransferDataSource, TransferError, initialize_single_file_resume,
    load_single_file_resume_checkpoint, stream_recv_resume_verified,
};

/// Delivers `limit` bytes of a valid response, then never returns.
struct StallingSource {
    bytes: Vec<u8>,
    offset: usize,
    limit: usize,
}

impl TransferDataSource for StallingSource {
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransferError> {
        if self.offset >= self.limit {
            std::future::pending::<()>().await;
        }
        let len = buf.len().min(self.limit - self.offset);
        buf[..len].copy_from_slice(&self.bytes[self.offset..self.offset + len]);
        self.offset += len;
        Ok(Some(len))
    }
}

/// Feed `limit` bytes of a valid response for a file of `size` bytes (or the
/// whole response when `limit` is `None`), stall, and return the in-memory
/// and durable checkpoint prefixes after the deadline plus one second.
async fn checkpoint_after_stall(size: usize, limit: Option<usize>) -> (u64, u64) {
    let temp = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(&temp.path().join("receive")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let sender = LocalIdentity::generate("sender").unwrap();
    let trust = FileTrustStore::open(temp.path().join("trust.cbor")).unwrap();
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: sender.device_id(),
            user_id: sender.user_id(),
            device_label: "sender".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let data = vec![0x5au8; size];
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&data).unwrap();
    source.seek(SeekFrom::Start(0)).unwrap();
    let tree = BaoTree::new(data.len() as u64, dropsite_transfers::BAO_BLOCK_SIZE);
    let mut outboard = PreOrderOutboard {
        tree,
        data: tempfile::tempfile().unwrap(),
        root: blake3::hash(&[]),
    };
    outboard.init_from(&source).unwrap();
    let key = "0123456789abcdef0123456789abcdef";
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
            id: FileResumeId([9; 16]),
            sender: sender.device_id(),
            receiver: LocalIdentity::generate("receiver").unwrap().device_id(),
            file_name: "stalled.bin".into(),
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
    let limit = limit.unwrap_or(encoded.len());
    let mut incoming = StallingSource {
        bytes: encoded,
        offset: 0,
        limit,
    };
    let ranges = [MissingFileRange {
        start: 0,
        end: data.len() as u64,
    }];
    let receive = stream_recv_resume_verified(
        &mut incoming,
        &staged,
        &proof,
        &mut record,
        &ranges,
        &budgets,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
        BlockingIoTracker::new(),
    );
    let stalled = tokio::time::timeout(CHECKPOINT_MAX_AGE + Duration::from_secs(1), receive).await;
    assert!(
        stalled.is_err(),
        "a response without clean EOF must not complete: {stalled:?}"
    );
    let durable = load_single_file_resume_checkpoint(&staged.transfer_dir, &budgets).unwrap();
    (record.checkpointed_prefix, durable.checkpointed_prefix)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_stream_checkpoints_pending_authenticated_data() {
    let (in_memory, durable) = checkpoint_after_stall(8 * 1024 * 1024, Some(1024 * 1024)).await;
    eprintln!("stalled checkpoint: in_memory={in_memory} durable={durable}");
    assert!(
        durable > 0,
        "pending authenticated data was not checkpointed during the stall"
    );
    assert_eq!(durable, in_memory);
    assert!(durable < 1024 * 1024);
}

/// The whole authenticated response arrives but the sender never closes the
/// stream. The final batch must still be checkpointed by the deadline, and
/// the receive must not complete, since publication requires clean EOF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_eof_checkpoints_the_final_authenticated_batch() {
    let size = 5 * 1024 * 1024 + 7;
    let (in_memory, durable) = checkpoint_after_stall(size, None).await;
    eprintln!("stalled eof checkpoint: in_memory={in_memory} durable={durable}");
    assert_eq!(durable, size as u64, "final batch waited for EOF");
    assert_eq!(durable, in_memory);
}
