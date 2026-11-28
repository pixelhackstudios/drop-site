use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};

use dropsite_transfers::{
    ConfinedReceiveRoot, DiskBackedOutboard, DurabilityLevel, FinalizeFaultHooks, FinalizeOutcome,
    PinnedSourceFile, RECEIVER_STREAM_BUFFER_BYTES, RecoveryOutcome, ResourceBudgetManager,
    SENDER_PREP_BUFFER_BYTES, SENDER_STREAM_BUFFER_BYTES, TransferBudgetConfig, TransferDataSink,
    TransferDataSource, TransferError, finalize_transfer_durable,
    finalize_transfer_durable_with_hooks, recover_all_finalizing, recover_post_finalization_crash,
    stream_blake3_file, stream_recv_verified, stream_send_verified,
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

#[tokio::test]
async fn test_bao_disk_backed_roundtrip_tamper_truncation_trailing_and_source_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let recv_root = ConfinedReceiveRoot::open(&dir.path().join("recv")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());

    for (idx, size) in [0usize, 1, 16 * 1024, 16 * 1024 + 7, 512 * 1024]
        .into_iter()
        .enumerate()
    {
        let src_path = dir.path().join(format!("src_{idx}.bin"));
        let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + idx) & 0xFF) as u8).collect();
        std::fs::write(&src_path, &payload).unwrap();
        let expected_blake3 = *blake3::hash(&payload).as_bytes();

        let pinned =
            PinnedSourceFile::open(&src_path, budgets.try_acquire_open_file().unwrap()).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let ob = DiskBackedOutboard::build(
            &pinned,
            &src_path,
            &cancel,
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
        assert_eq!(ob.root(), expected_blake3);

        let mut sink = MemSink(Vec::new());
        stream_send_verified(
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
        )
        .await
        .unwrap();

        let tid = format!("{idx:032x}");
        let staged = recv_root
            .create_staged_transfer(
                &tid,
                budgets.try_acquire_open_file().unwrap(),
                budgets.try_acquire_open_file().unwrap(),
            )
            .unwrap();
        let (payload_file, payload_permit, cleanup_handle) = staged.into_streaming_parts();
        let mut src = MemSource {
            data: sink.0.clone(),
            pos: 0,
        };
        let (synced_file, open_permit) = stream_recv_verified(
            &mut src,
            expected_blake3,
            size as u64,
            payload_file,
            payload_permit,
            cancel.clone(),
            Arc::new(AtomicU64::new(0)),
            budgets
                .try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES)
                .unwrap(),
        )
        .await
        .unwrap();
        let staged = cleanup_handle.reassemble(synced_file, open_permit);

        let out = finalize_transfer_durable(
            &recv_root,
            staged,
            &format!("out_{idx}.bin"),
            size as u64,
            expected_blake3,
            &cancel,
        )
        .unwrap();
        let expected_dur = if cfg!(windows) {
            DurabilityLevel::FileFlushedDirectorySyncUnavailable
        } else {
            DurabilityLevel::FullDirectoryAndFileSync
        };
        assert_eq!(
            out,
            FinalizeOutcome::DurablyCompleted {
                final_name: format!("out_{idx}.bin"),
                durability: expected_dur,
                cleanup_error: None
            }
        );
        assert_eq!(
            std::fs::read(recv_root.root_path().join(format!("out_{idx}.bin"))).unwrap(),
            payload
        );

        if size == 512 * 1024 {
            let mut tampered = sink.0.clone();
            let mid = tampered.len() / 2;
            tampered[mid] ^= 0x01;
            let mut trailing = sink.0.clone();
            trailing.push(0x42);
            let truncated = sink.0[..sink.0.len() - 10].to_vec();
            for (n, bad_wire) in [(100u32, tampered), (101, trailing), (102, truncated)] {
                let btid = format!("{n:032x}");
                let st_bad = recv_root
                    .create_staged_transfer(
                        &btid,
                        budgets.try_acquire_open_file().unwrap(),
                        budgets.try_acquire_open_file().unwrap(),
                    )
                    .unwrap();
                let (pf, pp, handle) = st_bad.into_streaming_parts();
                let err = stream_recv_verified(
                    &mut MemSource {
                        data: bad_wire,
                        pos: 0,
                    },
                    expected_blake3,
                    size as u64,
                    pf,
                    pp,
                    cancel.clone(),
                    Arc::new(AtomicU64::new(0)),
                    budgets
                        .try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES)
                        .unwrap(),
                )
                .await
                .err()
                .unwrap();
                assert!(
                    matches!(err, TransferError::IntegrityMismatch(_)),
                    "case {n} got {err:?}"
                );
                handle.cleanup(&recv_root).unwrap();
            }
        }
    }

    // 2. Same-length in-place mutation AFTER outboard build MUST be detected by stream_send_verified!
    let mut_path = dir.path().join("mut_inplace.bin");
    std::fs::write(&mut_path, vec![0xAA; 64 * 1024]).unwrap();
    let pinned =
        PinnedSourceFile::open(&mut_path, budgets.try_acquire_open_file().unwrap()).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let ob = DiskBackedOutboard::build(
        &pinned,
        &mut_path,
        &cancel,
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
    let mut rw = std::fs::OpenOptions::new()
        .write(true)
        .open(&mut_path)
        .unwrap();
    rw.seek(SeekFrom::Start(32 * 1024)).unwrap();
    rw.write_all(&[0xBB]).unwrap();
    drop(rw);
    let err = stream_send_verified(
        &pinned,
        &mut_path,
        ob,
        &mut MemSink(Vec::new()),
        cancel,
        Arc::new(AtomicU64::new(0)),
        budgets.try_acquire_open_file().unwrap(),
        budgets
            .try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES)
            .unwrap(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, TransferError::SourceMutated(_)),
        "got {err:?}"
    );

    // 3. Mid-prep cancel on DiskBackedOutboard::build MUST terminate immediately (never spin on EINTR!).
    let pinned_fresh =
        PinnedSourceFile::open(&mut_path, budgets.try_acquire_open_file().unwrap()).unwrap();
    let can_err = DiskBackedOutboard::build(
        &pinned_fresh,
        &mut_path,
        &AtomicBool::new(true),
        &AtomicU64::new(0),
        None,
        budgets.try_acquire_open_file().unwrap(),
        budgets.try_acquire_open_file().unwrap(),
        budgets
            .try_reserve_buffer_bytes(SENDER_PREP_BUFFER_BYTES)
            .unwrap(),
        budgets.try_acquire_hash_worker().unwrap(),
    )
    .err()
    .expect("cancelled outboard build must fail");
    assert!(
        matches!(can_err, TransferError::Cancelled),
        "got {can_err:?}"
    );
}

#[test]
fn test_exclusive_staging_concurrent_no_clobber_and_inode_verified_crash_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let root = Arc::new(ConfinedReceiveRoot::open(&dir.path().join("recv")).unwrap());
    let budgets = Arc::new(ResourceBudgetManager::new(TransferBudgetConfig::default()));

    let tid_dup = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut s1 = root
        .create_staged_transfer(
            tid_dup,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    s1.payload_file.write_all(b"precious").unwrap();
    assert!(
        root.create_staged_transfer(
            tid_dup,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap()
        )
        .is_err()
    );
    s1.cleanup(&root).unwrap();

    let mut handles = Vec::new();
    for i in 0..16u32 {
        let r = root.clone();
        let b = budgets.clone();
        handles.push(std::thread::spawn(move || {
            let tid = format!("{:032x}", i + 1000);
            let data = format!("worker-{i:02}-payload").into_bytes();
            let hash = *blake3::hash(&data).as_bytes();
            let mut st = r
                .create_staged_transfer(
                    &tid,
                    b.try_acquire_open_file().unwrap(),
                    b.try_acquire_open_file().unwrap(),
                )
                .unwrap();
            st.payload_file.write_all(&data).unwrap();
            match finalize_transfer_durable(
                &r,
                st,
                "report.txt",
                data.len() as u64,
                hash,
                &AtomicBool::new(false),
            )
            .unwrap()
            {
                FinalizeOutcome::DurablyCompleted { final_name, .. } => final_name,
                other => panic!("unexpected finalize outcome: {other:?}"),
            }
        }));
    }
    let names: std::collections::BTreeSet<String> =
        handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        names.len(),
        16,
        "16 concurrent racers must produce 16 unique files"
    );

    let tid_crash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let payload = b"crash-recovery-verified-content";
    let hash = *blake3::hash(payload).as_bytes();
    let mut st = root
        .create_staged_transfer(
            tid_crash,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st.payload_file.write_all(payload).unwrap();
    let out = finalize_transfer_durable_with_hooks(
        &root,
        st,
        "report.txt",
        payload.len() as u64,
        hash,
        &AtomicBool::new(false),
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
    )
    .unwrap();
    let crash_name = match out {
        FinalizeOutcome::FinalizedDurabilityUncertain { final_name, .. } => final_name,
        other => panic!("expected FinalizedDurabilityUncertain, got {other:?}"),
    };
    assert_eq!(crash_name, "report (16).txt");

    let rep = recover_all_finalizing(&root).unwrap();
    assert!(
        rep.errors.is_empty(),
        "unexpected recovery errors: {:?}",
        rep.errors
    );
    assert_eq!(rep.outcomes.len(), 1);
    assert!(matches!(
        &rep.outcomes[0].1,
        RecoveryOutcome::RecoveredCompleted { final_name }
            | RecoveryOutcome::RecoveredIdentityUncertain { final_name, .. } if final_name == &crash_name
    ));
    let mut f = std::fs::File::open(root.root_path().join(&crash_name)).unwrap();
    assert_eq!(
        stream_blake3_file(&mut f).unwrap(),
        (payload.len() as u64, hash)
    );

    let tid_decoy = "cccccccccccccccccccccccccccccccc";
    let mut st_d = root
        .create_staged_transfer(
            tid_decoy,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st_d.payload_file.write_all(payload).unwrap();
    let out_d = finalize_transfer_durable_with_hooks(
        &root,
        st_d,
        "decoy.bin",
        payload.len() as u64,
        hash,
        &AtomicBool::new(false),
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(
        out_d,
        FinalizeOutcome::FinalizedDurabilityUncertain { .. }
    ));
    let decoy_path = root.root_path().join("decoy.bin");
    let decoy_new = root.root_path().join("decoy.new");
    std::fs::write(&decoy_new, payload).unwrap();
    std::fs::remove_file(&decoy_path).unwrap();
    std::fs::rename(&decoy_new, &decoy_path).unwrap();
    assert!(recover_post_finalization_crash(&root, tid_decoy).is_err());
    root.cleanup_transfer_staging(tid_decoy).unwrap();

    let tid_can = "dddddddddddddddddddddddddddddddd";
    let mut st_c = root
        .create_staged_transfer(
            tid_can,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st_c.payload_file.write_all(b"aborted").unwrap();
    let can_out = finalize_transfer_durable(
        &root,
        st_c,
        "never.bin",
        7,
        *blake3::hash(b"aborted").as_bytes(),
        &AtomicBool::new(true),
    )
    .unwrap();
    assert_eq!(can_out, FinalizeOutcome::CancelledBeforeCommit);
    assert!(!root.root_path().join("never.bin").exists());

    let tid_sync = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let mut st_s = root
        .create_staged_transfer(
            tid_sync,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    st_s.payload_file.write_all(b"synced").unwrap();
    let sync_out = finalize_transfer_durable_with_hooks(
        &root,
        st_s,
        "sync_fail.bin",
        6,
        *blake3::hash(b"synced").as_bytes(),
        &AtomicBool::new(false),
        FinalizeFaultHooks {
            simulate_post_rename_sync_failure: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(
        sync_out,
        FinalizeOutcome::FinalizedDurabilityUncertain { .. }
    ));
    assert_eq!(
        std::fs::read(root.root_path().join("sync_fail.bin")).unwrap(),
        b"synced"
    );
    let rec_s = recover_all_finalizing(&root).unwrap();
    assert!(rec_s.errors.is_empty());
    assert_eq!(rec_s.outcomes.len(), 1);
}

#[cfg(unix)]
#[test]
fn test_planted_symlink_at_staging_dir_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let recv = dir.path().join("recv");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&recv).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, recv.join(".dropsite-staging")).unwrap();
    assert!(ConfinedReceiveRoot::open(&recv).is_err());
}
