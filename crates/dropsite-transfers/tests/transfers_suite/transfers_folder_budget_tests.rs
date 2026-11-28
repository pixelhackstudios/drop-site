use dropsite_protocol::{BAO_CHUNK_GROUP_LOG, FolderOffer, PROTOCOL_VERSION_V2, TransferId};
use dropsite_transfers::{
    FOLDER_STAGING_OVERHEAD_INODES, FreeSpaceProvider, MAX_FINALIZE_RECORD_BYTES,
    METADATA_OVERHEAD_BYTES_PER_ENTRY, ManifestFileEntry, MockFreeSpaceProvider,
    OUTBOARD_TEMP_INODES, ResourceBudgetManager, SINGLE_FILE_STAGING_OVERHEAD_INODES,
    StreamingManifestDecoder, TransferBudgetConfig, ValidatedFileName, ValidatedFolderOffer,
    ValidatedRelPath, encode_canonical_manifest, folder_estimated_staging_bytes,
    folder_required_inodes,
};

#[test]
fn test_inode_and_staging_byte_arithmetic_and_concurrent_aggregate_reservations() {
    assert_eq!(SINGLE_FILE_STAGING_OVERHEAD_INODES, 5);
    assert_eq!(FOLDER_STAGING_OVERHEAD_INODES, 7);
    assert_eq!(folder_required_inodes(10, 3).unwrap(), 20);
    assert!(folder_required_inodes(u64::MAX, 1).is_err());

    let est = folder_estimated_staging_bytes(1000, 10, 2, 512).unwrap();
    let expected = 1000
        + 12 * METADATA_OVERHEAD_BYTES_PER_ENTRY
        + 512
        + 10 * 32
        + MAX_FINALIZE_RECORD_BYTES as u64;
    assert_eq!(est, expected);
    assert!(folder_estimated_staging_bytes(u64::MAX, 1, 0, 1).is_err());

    // Two concurrent 100,000-entry transfers on a 150,000-free-inode filesystem:
    // first succeeds, second is atomically rejected until the first permit drops.
    let cfg = TransferBudgetConfig {
        min_free_space_bytes: 1024,
        min_free_inodes: 1024,
        ..TransferBudgetConfig::default()
    };
    let mgr = ResourceBudgetManager::new(cfg);
    let mock_fs = MockFreeSpaceProvider::with_inodes(10_000_000_000, 150_000);
    let avail_bytes = mock_fs.available_bytes(std::path::Path::new(".")).unwrap();
    let avail_inodes = mock_fs.available_inodes(std::path::Path::new("."));
    assert_eq!(avail_inodes, Some(150_000));

    let needed = folder_required_inodes(100_000, 0).unwrap();
    let (sp1, ip1) = mgr
        .try_reserve_staging_and_inodes(1_000_000, needed, avail_bytes, avail_inodes, true)
        .unwrap();
    assert_eq!(mgr.snapshot().reserved_staging_inodes, needed);

    assert!(
        mgr.try_reserve_staging_and_inodes(1_000_000, needed, avail_bytes, avail_inodes, true)
            .is_err(),
        "aggregate inode floor must reject second concurrent 100k-entry reservation"
    );

    // Shared-FS outboard permit accounts for its own temp inode too.
    let ob = mgr.try_reserve_outboard_bytes(4096).unwrap();
    assert_eq!(mgr.snapshot().reserved_outboard_inodes, OUTBOARD_TEMP_INODES);
    drop(ob);
    assert_eq!(mgr.snapshot().reserved_outboard_inodes, 0);

    drop((sp1, ip1));
    assert_eq!(mgr.snapshot().reserved_staging_inodes, 0);

    // Now the second transfer succeeds cleanly.
    let (_sp2, _ip2) = mgr
        .try_reserve_staging_and_inodes(1_000_000, needed, avail_bytes, avail_inodes, true)
        .unwrap();
}

#[test]
fn test_manifest_working_set_memory_accounts_for_scratch_and_releases_on_finish() {
    let cfg = TransferBudgetConfig {
        max_manifest_memory_bytes: 2 * 1024 * 1024,
        ..TransferBudgetConfig::default()
    };
    let root_name = ValidatedFileName::parse("Workspace").unwrap();
    let dirs = vec![ValidatedRelPath::parse("src", cfg.max_folder_depth).unwrap()];
    let mut files = Vec::new();
    for i in 0..1500u64 {
        files.push(ManifestFileEntry {
            path: ValidatedRelPath::parse(&format!("src/module_{i:04}.rs"), cfg.max_folder_depth)
                .unwrap(),
            size: 100,
        });
    }
    let (encoded, hash) = encode_canonical_manifest(&root_name, &dirs, &files, &cfg).unwrap();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x55; 16]),
        root_name: "Workspace".into(),
        file_count: files.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes: files.len() as u64 * 100,
        manifest_bytes: encoded.len() as u64,
        manifest_hash: hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let validated = ValidatedFolderOffer::validate(&[0x99; 32], &offer, &cfg).unwrap();
    let mgr = ResourceBudgetManager::new(cfg.clone());
    let mut dec = StreamingManifestDecoder::new(validated.clone(), mgr.clone()).unwrap();
    for chunk in encoded.chunks(4096) {
        dec.push_chunk(chunk).unwrap();
    }
    let peak_during_decode = mgr.snapshot().reserved_manifest_memory_bytes;
    assert!(peak_during_decode > encoded.len(), "working-set memory must exceed raw wire bytes");

    let (_manifest, retained_permits) = dec.finish().unwrap();
    let retained_after_finish = mgr.snapshot().reserved_manifest_memory_bytes;
    assert!(
        retained_after_finish < peak_during_decode,
        "transient collision/decode scratch permits must release on finish ({retained_after_finish} < {peak_during_decode})"
    );
    drop(retained_permits);
    assert_eq!(mgr.snapshot().reserved_manifest_memory_bytes, 0);

    // Tiny manifest memory cap rejects cleanly with zero leaked permits.
    let tiny_mgr = ResourceBudgetManager::new(TransferBudgetConfig {
        max_manifest_memory_bytes: 32 * 1024,
        ..TransferBudgetConfig::default()
    });
    let mut dec2 = StreamingManifestDecoder::new(validated, tiny_mgr.clone()).unwrap();
    let mut failed = false;
    for chunk in encoded.chunks(4096) {
        if dec2.push_chunk(chunk).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "tight max_manifest_memory_bytes must reject oversized working set");
    drop(dec2);
    assert_eq!(tiny_mgr.snapshot().reserved_manifest_memory_bytes, 0);
}
