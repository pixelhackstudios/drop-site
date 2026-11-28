use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dropsite_transfers::{
    BlockingIoTracker, BudgetSnapshot, ConfinedReceiveRoot, DiskBackedOutboard, PinnedSourceFile,
    RECEIVER_STREAM_BUFFER_BYTES, ResourceBudgetManager, SENDER_PREP_BUFFER_BYTES,
    SENDER_STREAM_BUFFER_BYTES, StreamIoFaultHooks, TransferBudgetConfig, TransferDataSink,
    TransferDataSource, TransferError, stream_recv_verified_with_hooks,
    stream_send_verified_with_hooks,
};

struct MemSink(Vec<u8>);
impl TransferDataSink for MemSink {
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), TransferError> {
        self.0.extend_from_slice(buf);
        Ok(())
    }
    fn finish(&mut self) -> Result<(), TransferError> {
        Ok(())
    }
}

struct MemSource {
    data: Vec<u8>,
    pos: usize,
}
impl TransferDataSource for MemSource {
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransferError> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let n = buf.len().min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(Some(n))
    }
}

async fn wait_active(tracker: &BlockingIoTracker) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while tracker.active_count() == 0 {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for blocking worker to enter I/O"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn test_p1_15_cancel_during_suspended_read_write_and_sync_retains_permits_until_worker_exit()
{
    let dir = tempfile::tempdir().unwrap();
    let recv_root = ConfinedReceiveRoot::open(&dir.path().join("recv")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());

    // Prepare a 320 KiB file (> 256 KiB write slab so receiver triggers both slab write AND final sync).
    let payload: Vec<u8> = (0..320 * 1024)
        .map(|i| ((i * 19 + 7) & 0xFF) as u8)
        .collect();
    let src_path = dir.path().join("payload_320k.bin");
    std::fs::write(&src_path, &payload).unwrap();
    let expected_root = *blake3::hash(&payload).as_bytes();

    // First generate a valid Bao wire image for the receiver write/sync cancellation tests.
    let wire_bytes = {
        let pinned =
            PinnedSourceFile::open(&src_path, budgets.try_acquire_open_file().unwrap()).unwrap();
        let ob = DiskBackedOutboard::build(
            &pinned,
            &src_path,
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
        let mut sink = MemSink(Vec::new());
        stream_send_verified_with_hooks(
            &pinned,
            &src_path,
            ob,
            &mut sink,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            budgets.try_acquire_open_file().unwrap(),
            budgets
                .try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES)
                .unwrap(),
            BlockingIoTracker::new(),
            StreamIoFaultHooks::default(),
        )
        .await
        .unwrap();
        sink.0
    };
    assert_eq!(budgets.snapshot(), BudgetSnapshot::default());

    // 1. Sender cancellation during deliberately suspended blocking slab READ (`read_delay_ms: 250`).
    {
        let pinned =
            PinnedSourceFile::open(&src_path, budgets.try_acquire_open_file().unwrap()).unwrap();
        let ob = DiskBackedOutboard::build(
            &pinned,
            &src_path,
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
        let tracker = BlockingIoTracker::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut sink = MemSink(Vec::new());
        {
            let fut = stream_send_verified_with_hooks(
                &pinned,
                &src_path,
                ob,
                &mut sink,
                cancel.clone(),
                Arc::new(AtomicU64::new(0)),
                budgets.try_acquire_open_file().unwrap(),
                budgets
                    .try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES)
                    .unwrap(),
                tracker.clone(),
                StreamIoFaultHooks {
                    read_delay_ms: 250,
                    ..Default::default()
                },
            );
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("expected blocking read to remain suspended"),
                _ = wait_active(&tracker) => {
                    cancel.store(true, Ordering::SeqCst);
                }
            }
            // Dropping `fut` right here MUST NOT drop permits while the blocking read thread still runs!
        }
        assert!(
            tracker.active_count() > 0,
            "blocking read worker exited too early"
        );
        assert_eq!(
            budgets.snapshot().reserved_buffer_bytes,
            SENDER_STREAM_BUFFER_BYTES
        );
        assert!(budgets.snapshot().active_open_files >= 3);
        tracker.wait_idle().await;
        assert_eq!(budgets.snapshot().reserved_buffer_bytes, 0);
        assert_eq!(budgets.snapshot().active_open_files, 1); // only `pinned` remains
    }
    assert_eq!(budgets.snapshot(), BudgetSnapshot::default());

    // 2. Receiver cancellation during deliberately suspended blocking slab WRITE (`write_delay_ms: 250`).
    {
        let key = "f1111111111111111111111111111111";
        let staged = recv_root
            .create_staged_transfer(
                key,
                budgets.try_acquire_open_file().unwrap(),
                budgets.try_acquire_open_file().unwrap(),
            )
            .unwrap();
        let (payload_file, payload_permit, cleanup_handle) = staged.into_streaming_parts();
        let tracker = BlockingIoTracker::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut src = MemSource {
            data: wire_bytes.clone(),
            pos: 0,
        };
        {
            let fut = stream_recv_verified_with_hooks(
                &mut src,
                expected_root,
                payload.len() as u64,
                payload_file,
                payload_permit,
                cancel.clone(),
                Arc::new(AtomicU64::new(0)),
                budgets
                    .try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES)
                    .unwrap(),
                tracker.clone(),
                StreamIoFaultHooks {
                    write_delay_ms: 250,
                    ..Default::default()
                },
            );
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("expected blocking write to remain suspended"),
                _ = wait_active(&tracker) => {
                    cancel.store(true, Ordering::SeqCst);
                }
            }
        }
        assert!(tracker.active_count() > 0);
        assert_eq!(
            budgets.snapshot().reserved_buffer_bytes,
            RECEIVER_STREAM_BUFFER_BYTES
        );
        assert_eq!(budgets.snapshot().active_open_files, 2); // payload.part in worker + staging.lock
        tracker.wait_idle().await;
        assert_eq!(budgets.snapshot().reserved_buffer_bytes, 0);
        assert_eq!(budgets.snapshot().active_open_files, 1); // staging.lock remains until cleanup
        // Cleanup MUST succeed cleanly (including on Windows where open handles block deletion)!
        cleanup_handle.cleanup(&recv_root).unwrap();
        assert_eq!(budgets.snapshot(), BudgetSnapshot::default());
    }

    // 3. Receiver cancellation during deliberately suspended blocking final SYNC (`sync_delay_ms: 250`).
    {
        let key = "f2222222222222222222222222222222";
        let staged = recv_root
            .create_staged_transfer(
                key,
                budgets.try_acquire_open_file().unwrap(),
                budgets.try_acquire_open_file().unwrap(),
            )
            .unwrap();
        let (payload_file, payload_permit, cleanup_handle) = staged.into_streaming_parts();
        let tracker = BlockingIoTracker::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut src = MemSource {
            data: wire_bytes,
            pos: 0,
        };
        {
            let fut = stream_recv_verified_with_hooks(
                &mut src,
                expected_root,
                payload.len() as u64,
                payload_file,
                payload_permit,
                cancel.clone(),
                Arc::new(AtomicU64::new(0)),
                budgets
                    .try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES)
                    .unwrap(),
                tracker.clone(),
                StreamIoFaultHooks {
                    sync_delay_ms: 250,
                    ..Default::default()
                },
            );
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("expected blocking sync to remain suspended"),
                _ = wait_active(&tracker) => {
                    cancel.store(true, Ordering::SeqCst);
                }
            }
        }
        assert!(tracker.active_count() > 0);
        assert_eq!(
            budgets.snapshot().reserved_buffer_bytes,
            RECEIVER_STREAM_BUFFER_BYTES
        );
        assert_eq!(budgets.snapshot().active_open_files, 2); // payload.part in worker + staging.lock
        tracker.wait_idle().await;
        assert_eq!(budgets.snapshot().reserved_buffer_bytes, 0);
        assert_eq!(budgets.snapshot().active_open_files, 1); // staging.lock remains until cleanup
        cleanup_handle.cleanup(&recv_root).unwrap();
        assert_eq!(budgets.snapshot(), BudgetSnapshot::default());
    }
}
