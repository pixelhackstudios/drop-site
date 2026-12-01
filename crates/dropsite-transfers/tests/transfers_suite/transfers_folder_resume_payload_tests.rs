use std::fs;
use std::sync::atomic::AtomicBool;

use dropsite_identity::DeviceId;
use dropsite_transfers::{
    ConfinedReceiveRoot, FinalizeFaultHooks, ResourceBudgetManager,
    finalize_resumed_folder_durable_guarded,
};

pub(super) async fn exercise_interrupted_payload(
    data: &[u8],
    root: &ConfinedReceiveRoot,
    owner: DeviceId,
    key: &str,
    budgets: &ResourceBudgetManager,
    stage: dropsite_transfers::StagedFolderTransfer,
    stage_path: &std::path::Path,
) {
    use std::io::{Cursor, Seek, SeekFrom, Write};
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;

    use bao_tree::io::outboard::PreOrderOutboard;
    use bao_tree::io::sync::{CreateOutboard, encode_ranges_validated};
    use bao_tree::{BaoTree, ChunkRanges};
    use dropsite_protocol::file_resume::MissingFileRange;
    use dropsite_transfers::{
        BAO_BLOCK_SIZE, BlockingIoTracker, DirHandleCache, FolderResumePayload,
        FolderResumeSendFile, OsFreeSpaceProvider, ScannedFolderPlan, TransferError,
        load_folder_resume_receiver,
    };

    use super::transfers_resume_checkpoint_tests::EncodedSink;
    use super::transfers_resume_repair_tests::EncodedSource;

    let stage = Arc::new(stage);
    let cancel = Arc::new(AtomicBool::new(false));
    let tracker = BlockingIoTracker::new();
    let mut source = Cursor::new(data);
    let mut outboard = PreOrderOutboard {
        tree: BaoTree::new(data.len() as u64, BAO_BLOCK_SIZE),
        data: tempfile::tempfile().unwrap(),
        root: blake3::hash(&[]),
    };
    outboard.init_from(&mut source).unwrap();
    let mut bytes = Vec::new();
    encode_ranges_validated(data, &outboard, &ChunkRanges::all(), &mut bytes).unwrap();
    let mut framed = Vec::new();
    for part in bytes.chunks(dropsite_transfers::DEFAULT_SLAB_BYTES) {
        framed.extend_from_slice(&(part.len() as u32).to_be_bytes());
        framed.extend_from_slice(part);
    }
    framed.truncate(framed.len() / 2 + 128 * 1024);
    let (record, manifest, mut catalog) =
        load_folder_resume_receiver(&stage, budgets, &cancel).unwrap();
    {
        let mut file =
            FolderResumePayload::open(stage.clone(), &record, &manifest, &mut catalog, 0, budgets)
                .unwrap();
        let ranges = file.missing_ranges(budgets, &cancel).unwrap();
        assert_eq!(
            ranges,
            [MissingFileRange {
                start: 0,
                end: data.len() as u64
            }]
        );
        let result = file
            .receive(
                &mut EncodedSource {
                    bytes: framed,
                    offset: 0,
                },
                &ranges,
                budgets,
                cancel.clone(),
                Arc::new(AtomicU64::new(0)),
                tracker.clone(),
            )
            .await;
        assert!(matches!(result, Err(TransferError::ResumeInterrupted)));
        tracker.wait_idle().await;
    }
    drop(catalog);
    drop(stage);

    let path = stage_path
        .join(dropsite_transfers::STAGED_FOLDER_TREE_NAME)
        .join("sub/file");
    let mut damaged = fs::OpenOptions::new().write(true).open(&path).unwrap();
    let group = 16 * 1024;
    damaged.seek(SeekFrom::Start(group)).unwrap();
    damaged.write_all(&[0x72]).unwrap();
    damaged.sync_all().unwrap();
    drop(damaged);
    let stage = Arc::new(
        root.claim_folder_resume_stage(key, owner, budgets)
            .unwrap()
            .unwrap(),
    );
    let (record, manifest, mut catalog) =
        load_folder_resume_receiver(&stage, budgets, &cancel).unwrap();
    assert_eq!(
        FolderResumePayload::pending_index(&stage, budgets).unwrap(),
        Some(0)
    );
    let mut file =
        FolderResumePayload::open(stage.clone(), &record, &manifest, &mut catalog, 0, budgets)
            .unwrap();
    assert!(matches!(
        file.missing_ranges(budgets, &AtomicBool::new(true)),
        Err(TransferError::Cancelled)
    ));
    let ranges = file.missing_ranges(budgets, &cancel).unwrap();
    assert_eq!(
        ranges,
        [
            MissingFileRange {
                start: group,
                end: 2 * group
            },
            MissingFileRange {
                start: 4 * 1024 * 1024,
                end: data.len() as u64
            },
        ]
    );
    let sender = tempfile::tempdir().unwrap();
    let source_root = sender.path().join("project");
    fs::create_dir_all(source_root.join("sub")).unwrap();
    fs::write(source_root.join("sub/file"), data).unwrap();
    fs::write(source_root.join("z-empty"), b"").unwrap();
    let plan = Arc::new(ScannedFolderPlan::scan(&source_root, budgets.clone(), &cancel).unwrap());
    let sender_file = FolderResumeSendFile::prepare(
        plan.clone(),
        0,
        *outboard.root.as_bytes(),
        &mut DirHandleCache::new(),
        budgets,
        &OsFreeSpaceProvider,
        None,
        &cancel,
        &AtomicU64::new(0),
    )
    .unwrap();
    let mut sink = EncodedSink(Vec::new());
    sender_file
        .send(
            &ranges,
            &mut sink,
            budgets,
            cancel.clone(),
            Arc::new(AtomicU64::new(0)),
            tracker.clone(),
        )
        .await
        .unwrap();
    let received = Arc::new(AtomicU64::new(0));
    let segment_end = sink.0.len();
    let empty_sender = FolderResumeSendFile::prepare(
        plan,
        1,
        *blake3::hash(b"").as_bytes(),
        &mut DirHandleCache::new(),
        budgets,
        &OsFreeSpaceProvider,
        None,
        &cancel,
        &AtomicU64::new(0),
    )
    .unwrap();
    empty_sender
        .send(
            &[],
            &mut sink,
            budgets,
            cancel.clone(),
            Arc::new(AtomicU64::new(0)),
            tracker.clone(),
        )
        .await
        .unwrap();
    assert_eq!(&sink.0[segment_end..], &[0; 4]);
    sink.0.extend_from_slice(b"next");
    let mut incoming = EncodedSource {
        bytes: sink.0,
        offset: 0,
    };
    file.receive(
        &mut incoming,
        &ranges,
        budgets,
        cancel.clone(),
        received.clone(),
        tracker.clone(),
    )
    .await
    .unwrap();
    assert_eq!(incoming.offset, segment_end);
    let cancelled = || cancel.load(std::sync::atomic::Ordering::Relaxed);
    let file_durability = file.finish(budgets, cancelled).unwrap();
    assert_eq!(
        received.load(std::sync::atomic::Ordering::Relaxed),
        4 * 1024 * 1024 + group
    );
    assert_eq!(
        FolderResumePayload::pending_index(&stage, budgets).unwrap(),
        None
    );
    assert_eq!(fs::read(path).unwrap(), data);
    assert!(
        FolderResumePayload::verify_complete(
            &stage,
            &manifest,
            &mut catalog,
            0,
            budgets,
            cancelled
        )
        .unwrap()
    );
    let mut empty =
        FolderResumePayload::open(stage.clone(), &record, &manifest, &mut catalog, 1, budgets)
            .unwrap();
    let empty_ranges = empty.missing_ranges(budgets, &cancel).unwrap();
    assert!(empty_ranges.is_empty());
    empty
        .receive(
            &mut incoming,
            &empty_ranges,
            budgets,
            cancel.clone(),
            received.clone(),
            tracker,
        )
        .await
        .unwrap();
    assert_eq!(&incoming.bytes[incoming.offset..], b"next");
    assert_eq!(
        received.load(std::sync::atomic::Ordering::Relaxed),
        4 * 1024 * 1024 + group
    );
    assert_eq!(empty.finish(budgets, cancelled).unwrap(), file_durability);
    assert!(
        FolderResumePayload::verify_complete(
            &stage,
            &manifest,
            &mut catalog,
            1,
            budgets,
            cancelled
        )
        .unwrap()
    );
    let tree_root = catalog.tree_root();
    drop(catalog);
    let guarded = std::cell::Cell::new(false);
    let outcome = finalize_resumed_folder_durable_guarded(
        root,
        Arc::try_unwrap(stage).ok().unwrap(),
        &manifest,
        tree_root,
        file_durability,
        budgets,
        &cancel,
        FinalizeFaultHooks::default(),
        &|_| {
            assert!(stage_path.join("finalize.cbor").is_file());
            guarded.set(true);
            false
        },
        |_| {},
    )
    .unwrap();
    assert!(guarded.get());
    assert!(matches!(
        outcome,
        dropsite_transfers::FinalizeOutcome::CancelledBeforeCommit
    ));
    assert!(!stage_path.exists());
    assert!(
        !stage_path
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("project")
            .exists()
    );
}
