use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, MAX_MANIFEST_CHUNK_BYTES, PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    BlockingIoTracker, CanonicalManifestEncoder, ConfinedReceiveRoot, FinalizeOutcome,
    FolderSendProgress, MockFreeSpaceProvider, RECEIVER_STREAM_BUFFER_BYTES, ResourceBudgetManager,
    SENDER_STREAM_BUFFER_BYTES, STAGED_FOLDER_TREE_NAME, STAGING_DIR_NAME, ScannedFolderPlan,
    StreamIoFaultHooks, StreamingManifestDecoder, TransferBudgetConfig, TransferDataSink,
    TransferDataSource, TransferError, ValidatedFolderOffer, finalize_folder_durable,
    stream_recv_folder_verified, stream_send_folder_verified,
};

struct VecSink(Vec<u8>);
impl TransferDataSink for VecSink {
    async fn write_all(&mut self, data: &[u8]) -> Result<(), TransferError> {
        self.0.extend_from_slice(data);
        Ok(())
    }
    fn finish(&mut self) -> Result<(), TransferError> {
        Ok(())
    }
}

struct VecSource {
    data: Vec<u8>,
    pos: usize,
}
impl TransferDataSource for VecSource {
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

#[cfg(target_os = "linux")]
fn count_open_fds() -> usize {
    fs::read_dir("/proc/self/fd")
        .map(|rd| rd.count())
        .unwrap_or(0)
}

#[tokio::test]
async fn test_p1_06_deep_nesting_handle_accounting_and_no_cleanup_deadlock() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("DeepTree");
    let mut deep = src.clone();
    for i in 0..48u32 {
        deep = deep.join(format!("d{i:02}"));
    }
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("leaf.txt"), b"deep-leaf-data").unwrap();

    // Deliberately tight open-file budget (8 handles!) for a 48-level deep directory tree.
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig {
        max_open_files: 8,
        ..TransferBudgetConfig::default()
    });
    let cancel = Arc::new(AtomicBool::new(false));
    let plan = Arc::new(ScannedFolderPlan::scan(&src, budgets.clone(), &cancel).unwrap());
    assert_eq!(plan.dirs().len(), 48);
    assert_eq!(plan.files().len(), 1);
    assert!(
        budgets.peak_open_files() <= 5,
        "depth-48 scan must stay O(1) handles (<=5), measured peak {}",
        budgets.peak_open_files()
    );

    let tid = TransferId([0x91; 16]);
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: tid,
        root_name: "DeepTree".into(),
        file_count: 1,
        dir_count: 48,
        total_bytes: plan.total_bytes(),
        manifest_bytes: plan.manifest_bytes(),
        manifest_hash: plan.manifest_hash(),
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let val = ValidatedFolderOffer::validate(&[0x92; 32], &offer, budgets.config()).unwrap();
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
    let manifest = dec.finish().unwrap();

    let mut sink = VecSink(Vec::new());
    let _ = stream_send_folder_verified(
        plan.clone(),
        tid,
        &mut sink,
        budgets.clone(),
        Arc::new(MockFreeSpaceProvider::with_inodes(10_000_000_000, 100_000)),
        None,
        budgets
            .try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES)
            .unwrap(),
        cancel.clone(),
        FolderSendProgress::default(),
        BlockingIoTracker::new(),
        StreamIoFaultHooks::default(),
    )
    .await
    .unwrap();
    drop(plan);

    let recv_dir = tmp.path().join("recv");
    let root = ConfinedReceiveRoot::open(&recv_dir).unwrap();
    let staged = Arc::new(
        root.create_staged_folder_transfer(
            "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0",
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap(),
    );
    assert_eq!(budgets.snapshot().active_open_files, 3);
    staged
        .create_manifest_dirs(&manifest, &budgets, &cancel, |_| {})
        .unwrap();
    let mut source = VecSource {
        data: sink.0,
        pos: 0,
    };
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
        Arc::new(AtomicU64::new(0)),
        BlockingIoTracker::new(),
        StreamIoFaultHooks::default(),
    )
    .await
    .unwrap();
    let staged = Arc::try_unwrap(staged).ok().unwrap();
    let fin = finalize_folder_durable(
        &root,
        staged,
        &manifest,
        recv_res.tree_root,
        &recv_res.file_roots,
        recv_res.files_durability,
        &budgets,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(matches!(fin, FinalizeOutcome::DurablyCompleted { .. }));
    assert!(budgets.peak_open_files() <= 8);

    // Verify cleanup succeeds with ZERO remaining budget permits (cannot deadlock!) and O(1) FDs.
    let staged_clean = root
        .create_staged_folder_transfer(
            "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    staged_clean
        .create_manifest_dirs(&manifest, &budgets, &cancel, |_| {})
        .unwrap();
    // Exhaust all remaining open-file permits before running cleanup!
    let mut held = Vec::new();
    while let Ok(p) = budgets.try_acquire_open_file() {
        held.push(p);
    }
    assert!(budgets.try_acquire_open_file().is_err());
    #[cfg(target_os = "linux")]
    let fds_before = count_open_fds();
    staged_clean.cleanup(&root).unwrap();
    #[cfg(target_os = "linux")]
    {
        let fds_after = count_open_fds();
        assert!(
            fds_after <= fds_before + 2,
            "cleanup leaked FDs: before={fds_before} after={fds_after}"
        );
    }
    drop(held);
    drop(manifest);
    assert_eq!(budgets.snapshot().active_open_files, 0);
}

#[cfg(unix)]
#[test]
fn test_p1_05_unix_hostile_destination_symlinks_locks_and_cleanup_confinement() {
    use std::os::unix::fs::symlink;

    use dropsite_transfers::{STAGING_COORD_LOCK_NAME, recover_post_finalization_crash};

    let tmp = tempfile::tempdir().unwrap();
    let victim = tmp.path().join("victim");
    fs::create_dir_all(&victim).unwrap();
    fs::write(victim.join("precious.txt"), b"do-not-delete").unwrap();

    // 1. Symlink at receive_dir rejected.
    let sym_recv = tmp.path().join("sym_recv");
    symlink(&victim, &sym_recv).unwrap();
    assert!(ConfinedReceiveRoot::open(&sym_recv).is_err());

    // 2. Hostile symlink or hardlink at `.dropsite-staging/.staging.lock` rejected.
    let recv_lock = tmp.path().join("recv_lock");
    fs::create_dir_all(recv_lock.join(STAGING_DIR_NAME)).unwrap();
    symlink(
        victim.join("precious.txt"),
        recv_lock
            .join(STAGING_DIR_NAME)
            .join(STAGING_COORD_LOCK_NAME),
    )
    .unwrap();
    assert!(ConfinedReceiveRoot::open(&recv_lock).is_err());
    fs::remove_file(
        recv_lock
            .join(STAGING_DIR_NAME)
            .join(STAGING_COORD_LOCK_NAME),
    )
    .unwrap();
    fs::hard_link(
        victim.join("precious.txt"),
        recv_lock
            .join(STAGING_DIR_NAME)
            .join(STAGING_COORD_LOCK_NAME),
    )
    .unwrap();
    assert!(ConfinedReceiveRoot::open(&recv_lock).is_err());

    // 3. Planted symlink inside `payload-tree/` pointing at external victim dir: cleanup removes
    //    ONLY the symlink and preserves victim contents untouched!
    let recv = tmp.path().join("recv_clean");
    let root = ConfinedReceiveRoot::open(&recv).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let key = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";
    let staged = root
        .create_staged_folder_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let tree_path = recv
        .join(STAGING_DIR_NAME)
        .join(key)
        .join(STAGED_FOLDER_TREE_NAME);
    symlink(&victim, tree_path.join("escape_link")).unwrap();
    staged.cleanup(&root).unwrap();
    assert_eq!(
        fs::read(victim.join("precious.txt")).unwrap(),
        b"do-not-delete"
    );

    // 4. Planted symlink at `<staging_key>/finalize.cbor` rejected by recovery.
    let key2 = "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2";
    let tdir = recv.join(STAGING_DIR_NAME).join(key2);
    fs::create_dir_all(&tdir).unwrap();
    symlink(victim.join("precious.txt"), tdir.join("finalize.cbor")).unwrap();
    assert!(recover_post_finalization_crash(&root, key2).is_err());
}

#[cfg(windows)]
#[test]
fn test_p1_05_windows_junctions_reparse_points_and_ancestor_replacement() {
    use std::path::Path;
    fn create_junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
    }

    let tmp = tempfile::tempdir().unwrap();
    let victim = tmp.path().join("victim");
    fs::create_dir_all(&victim).unwrap();
    fs::write(victim.join("precious.txt"), b"windows-precious").unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let cancel = AtomicBool::new(false);

    // 1. Junction inside source folder rejected by ScannedFolderPlan::scan.
    let src_junc = tmp.path().join("SrcWithJunction");
    fs::create_dir_all(&src_junc).unwrap();
    create_junction(&src_junc.join("junc"), &victim);
    assert!(matches!(
        ScannedFolderPlan::scan(&src_junc, budgets.clone(), &cancel),
        Err(TransferError::UnsupportedSourceType(_))
    ));

    // 2. Junction at receive_dir or .dropsite-staging rejected by ConfinedReceiveRoot::open.
    let recv_junc = tmp.path().join("RecvJunction");
    create_junction(&recv_junc, &victim);
    assert!(ConfinedReceiveRoot::open(&recv_junc).is_err());
    let recv_stg_junc = tmp.path().join("RecvStgJunc");
    fs::create_dir_all(&recv_stg_junc).unwrap();
    create_junction(&recv_stg_junc.join(STAGING_DIR_NAME), &victim);
    assert!(ConfinedReceiveRoot::open(&recv_stg_junc).is_err());

    // 3. Junction planted inside payload-tree/ before cleanup: cleanup unlinks junction ONLY!
    let recv = tmp.path().join("RecvReal");
    let root = ConfinedReceiveRoot::open(&recv).unwrap();
    let key = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";
    let staged = root
        .create_staged_folder_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    create_junction(
        &recv
            .join(STAGING_DIR_NAME)
            .join(key)
            .join(STAGED_FOLDER_TREE_NAME)
            .join("junc"),
        &victim,
    );
    staged.cleanup(&root).unwrap();
    assert_eq!(
        fs::read(victim.join("precious.txt")).unwrap(),
        b"windows-precious"
    );

    // 4. Ancestor directory replacement on source tree detected.
    let src_anc = tmp.path().join("SrcAnc");
    fs::create_dir_all(src_anc.join("sub")).unwrap();
    fs::write(src_anc.join("sub/f.txt"), b"hello").unwrap();
    let plan = ScannedFolderPlan::scan(&src_anc, budgets.clone(), &cancel).unwrap();
    fs::rename(src_anc.join("sub"), tmp.path().join("sub_moved")).unwrap();
    fs::create_dir_all(src_anc.join("sub")).unwrap();
    fs::write(src_anc.join("sub/f.txt"), b"hello").unwrap();
    assert!(matches!(
        plan.audit_unchanged(&budgets, &cancel, |_| {}),
        Err(TransferError::SourceMutated(_))
    ));
}
