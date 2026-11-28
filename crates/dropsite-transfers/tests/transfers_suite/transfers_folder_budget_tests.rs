use std::time::Instant;

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, MAX_MANIFEST_CHUNK_BYTES, PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    CanonicalManifestEncoder, DEFAULT_MAX_MANIFEST_MEMORY_BYTES, ENCODER_SCRATCH_BYTES,
    FOLDER_STAGING_OVERHEAD_INODES, FreeSpaceProvider, MAX_FINALIZE_RECORD_BYTES,
    METADATA_OVERHEAD_BYTES_PER_ENTRY, ManifestFileEntry, MockFreeSpaceProvider,
    OUTBOARD_TEMP_INODES, ResourceBudgetManager, SINGLE_FILE_STAGING_OVERHEAD_INODES,
    StreamingManifestDecoder, TransferBudgetConfig, ValidatedFileName, ValidatedFolderOffer,
    ValidatedRelPath, compute_manifest_digest, folder_estimated_staging_bytes,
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
    let sp1 = mgr
        .try_reserve_staging_and_inodes(1_000_000, needed, avail_bytes, avail_inodes, true)
        .unwrap();
    assert_eq!(sp1.inodes(), needed);
    assert_eq!(mgr.snapshot().reserved_staging_inodes, needed);

    assert!(
        mgr.try_reserve_staging_and_inodes(1_000_000, needed, avail_bytes, avail_inodes, true)
            .is_err(),
        "aggregate inode floor must reject second concurrent 100k-entry reservation"
    );

    let ob = mgr.try_reserve_outboard_bytes(4096).unwrap();
    assert_eq!(
        mgr.snapshot().reserved_outboard_inodes,
        OUTBOARD_TEMP_INODES
    );
    drop(ob);
    assert_eq!(mgr.snapshot().reserved_outboard_inodes, 0);

    drop(sp1);
    assert_eq!(mgr.snapshot().reserved_staging_inodes, 0);

    let _sp2 = mgr
        .try_reserve_staging_and_inodes(1_000_000, needed, avail_bytes, avail_inodes, true)
        .unwrap();
}

#[test]
fn test_p1_03_single_file_staging_and_mixed_shared_fs_inode_orders() {
    let mgr = ResourceBudgetManager::new(TransferBudgetConfig {
        min_free_space_bytes: 1024,
        min_free_inodes: 10,
        ..TransferBudgetConfig::default()
    });
    let sp = mgr
        .try_reserve_staging_with_space(4096, 100_000, true)
        .unwrap();
    assert_eq!(
        mgr.snapshot().reserved_staging_inodes,
        SINGLE_FILE_STAGING_OVERHEAD_INODES,
        "P1-03: single-file StagingSpacePermit must retain its inode reservation until dropped"
    );
    drop(sp);
    assert_eq!(mgr.snapshot().reserved_staging_inodes, 0);

    // Order A: folder (20) -> single-file (5) -> outboard (1) with 36 total inodes (floor 10 => 26 usable).
    let avail = Some(36u64);
    let f_permit = mgr
        .try_reserve_staging_and_inodes(1000, 20, 1_000_000, avail, true)
        .unwrap();
    let s_permit = mgr
        .try_reserve_staging_and_inodes(
            1000,
            SINGLE_FILE_STAGING_OVERHEAD_INODES,
            1_000_000,
            avail,
            true,
        )
        .unwrap();
    let ob_permit = mgr
        .try_reserve_outboard_with_space_and_inodes(1000, 1_000_000, avail, true)
        .unwrap();
    assert_eq!(mgr.snapshot().reserved_staging_inodes, 25);
    assert_eq!(mgr.snapshot().reserved_outboard_inodes, 1);
    assert!(
        mgr.try_reserve_outboard_with_space_and_inodes(1000, 1_000_000, avail, true)
            .is_err()
    );
    assert!(
        mgr.try_reserve_staging_and_inodes(
            1000,
            SINGLE_FILE_STAGING_OVERHEAD_INODES,
            1_000_000,
            avail,
            true
        )
        .is_err()
    );
    drop((f_permit, s_permit, ob_permit));
    assert_eq!(mgr.snapshot().reserved_staging_inodes, 0);
    assert_eq!(mgr.snapshot().reserved_outboard_inodes, 0);

    // Order B (reverse): outboard (1) -> single-file (5) -> folder (20) on same 36-inode pool.
    let ob2 = mgr
        .try_reserve_outboard_with_space_and_inodes(1000, 1_000_000, avail, true)
        .unwrap();
    let s2 = mgr
        .try_reserve_staging_and_inodes(
            1000,
            SINGLE_FILE_STAGING_OVERHEAD_INODES,
            1_000_000,
            avail,
            true,
        )
        .unwrap();
    assert!(
        mgr.try_reserve_staging_and_inodes(1000, 21, 1_000_000, avail, true)
            .is_err()
    );
    let f2 = mgr
        .try_reserve_staging_and_inodes(1000, 20, 1_000_000, avail, true)
        .unwrap();
    assert_eq!(mgr.snapshot().reserved_staging_inodes, 25);
    assert_eq!(mgr.snapshot().reserved_outboard_inodes, 1);
    drop((ob2, s2, f2));
    assert_eq!(mgr.snapshot().reserved_staging_inodes, 0);
    assert_eq!(mgr.snapshot().reserved_outboard_inodes, 0);
}

#[test]
fn test_p1_01_p1_02_p1_04_budgeted_encoder_and_decoder_lifetimes() {
    let cfg = TransferBudgetConfig {
        max_manifest_memory_bytes: 2 * 1024 * 1024,
        ..TransferBudgetConfig::default()
    };
    let root_name = ValidatedFileName::parse("Workspace").unwrap();
    let dirs = vec![ValidatedRelPath::parse("src", cfg.max_folder_depth).unwrap()];
    let mut files = Vec::new();
    for i in 0..2500u64 {
        files.push(ManifestFileEntry {
            path: ValidatedRelPath::parse(&format!("src/module_{i:04}.rs"), cfg.max_folder_depth)
                .unwrap(),
            size: 100,
        });
    }
    let enc_mgr = ResourceBudgetManager::new(cfg.clone());
    let (manifest_bytes, hash) =
        compute_manifest_digest(&root_name, &dirs, &files, &enc_mgr).unwrap();
    assert_eq!(enc_mgr.snapshot().reserved_manifest_memory_bytes, 0);
    assert!(manifest_bytes as usize > MAX_MANIFEST_CHUNK_BYTES);
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x55; 16]),
        root_name: "Workspace".into(),
        file_count: files.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes: files.len() as u64 * 100,
        manifest_bytes,
        manifest_hash: hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let validated = ValidatedFolderOffer::validate(&[0x99; 32], &offer, &cfg).unwrap();

    // Full streaming decode at max chunk size (48 KiB) + ownership-safe BudgetedManifestChunk & BudgetedFolderManifest.
    let dec_mgr = ResourceBudgetManager::new(cfg.clone());
    let mut dec = StreamingManifestDecoder::new(validated.clone(), dec_mgr.clone()).unwrap();
    assert!(
        dec.push_chunk(&vec![0u8; MAX_MANIFEST_CHUNK_BYTES + 1])
            .is_err()
    );
    let mut enc = CanonicalManifestEncoder::new(
        &root_name,
        &dirs,
        &files,
        enc_mgr.clone(),
        MAX_MANIFEST_CHUNK_BYTES,
    )
    .unwrap();
    assert_eq!(enc.scratch_accounted_bytes(), ENCODER_SCRATCH_BYTES);
    while let Some(chunk) = enc.next_chunk().unwrap() {
        assert_eq!(
            enc_mgr.snapshot().reserved_manifest_memory_bytes,
            ENCODER_SCRATCH_BYTES + MAX_MANIFEST_CHUNK_BYTES
        );
        dec.push_chunk(chunk.data()).unwrap();
        drop(chunk);
        assert_eq!(
            enc_mgr.snapshot().reserved_manifest_memory_bytes,
            ENCODER_SCRATCH_BYTES
        );
    }
    drop(enc);
    assert_eq!(enc_mgr.snapshot().reserved_manifest_memory_bytes, 0);

    let peak_during_decode = dec_mgr.snapshot().reserved_manifest_memory_bytes;
    assert!(peak_during_decode > manifest_bytes as usize);

    let budgeted = dec.finish().unwrap();
    let retained_after_finish = dec_mgr.snapshot().reserved_manifest_memory_bytes;
    assert_eq!(retained_after_finish, budgeted.accounted_bytes());
    assert!(budgeted.accounted_bytes() >= budgeted.calculated_retained_bytes());
    assert!(retained_after_finish < peak_during_decode);
    drop(budgeted);
    assert_eq!(dec_mgr.snapshot().reserved_manifest_memory_bytes, 0);

    // P1-01: Max-sized (48 KiB) valid chunk under constrained 256 KiB budget rejects BEFORE over-allocating.
    let tight_mgr = ResourceBudgetManager::new(TransferBudgetConfig {
        max_manifest_memory_bytes: 256 * 1024,
        ..TransferBudgetConfig::default()
    });
    let mut dec2 = StreamingManifestDecoder::new(validated, tight_mgr.clone()).unwrap();
    let mut enc2 =
        CanonicalManifestEncoder::new(&root_name, &dirs, &files, enc_mgr, MAX_MANIFEST_CHUNK_BYTES)
            .unwrap();
    let mut rejected = false;
    while let Some(chunk) = enc2.next_chunk().unwrap() {
        assert_eq!(chunk.data().len(), MAX_MANIFEST_CHUNK_BYTES);
        if dec2.push_chunk(chunk.data()).is_err() {
            rejected = true;
            break;
        }
        assert!(tight_mgr.snapshot().reserved_manifest_memory_bytes <= 256 * 1024);
    }
    assert!(
        rejected,
        "constrained 256 KiB budget must reject max-sized chunk stream"
    );
    drop(dec2);
    assert_eq!(tight_mgr.snapshot().reserved_manifest_memory_bytes, 0);
}

#[test]
fn test_100k_entry_manifest_working_set_measurement() {
    let cfg = TransferBudgetConfig::default();
    let root_name = ValidatedFileName::parse("Corpus100k").unwrap();
    let mut dirs = Vec::with_capacity(1_000);
    let mut files = Vec::with_capacity(99_000);
    for d in 0..1_000u32 {
        let dir_path = format!("bucket_{d:04}");
        dirs.push(ValidatedRelPath::parse(&dir_path, cfg.max_folder_depth).unwrap());
        for f in 0..99u32 {
            let file_path = format!("{dir_path}/asset_{f:03}.bin");
            files.push(ManifestFileEntry {
                path: ValidatedRelPath::parse(&file_path, cfg.max_folder_depth).unwrap(),
                size: 4096,
            });
        }
    }
    let t0 = Instant::now();
    let shared_mgr = ResourceBudgetManager::new(cfg.clone());
    let (manifest_bytes, hash) =
        compute_manifest_digest(&root_name, &dirs, &files, &shared_mgr).unwrap();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x77; 16]),
        root_name: "Corpus100k".into(),
        file_count: files.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes: files.len() as u64 * 4096,
        manifest_bytes,
        manifest_hash: hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let validated = ValidatedFolderOffer::validate(&[0x33; 32], &offer, &cfg).unwrap();
    let mut dec = StreamingManifestDecoder::new(validated, shared_mgr.clone()).unwrap();
    let mut enc = CanonicalManifestEncoder::new(
        &root_name,
        &dirs,
        &files,
        shared_mgr.clone(),
        MAX_MANIFEST_CHUNK_BYTES,
    )
    .unwrap();
    let mut chunks = 0u64;
    while let Some(chunk) = enc.next_chunk().unwrap() {
        dec.push_chunk(chunk.data()).unwrap();
        drop(chunk);
        chunks += 1;
    }
    drop(enc);
    let peak_reserved = shared_mgr.peak_manifest_memory_bytes();
    let budgeted = dec.finish().unwrap();
    let elapsed_ms = t0.elapsed().as_millis();
    let retained_reserved = budgeted.accounted_bytes();
    let calc_retained = budgeted.calculated_retained_bytes();
    eprintln!(
        "M1.3_100K_MEASUREMENT entries=100000 encoded_bytes={manifest_bytes} chunks={chunks} \
         peak_reserved_bytes={peak_reserved} retained_reserved_bytes={retained_reserved} \
         calculated_retained_bytes={calc_retained} budget_cap_bytes={DEFAULT_MAX_MANIFEST_MEMORY_BYTES} \
         elapsed_ms={elapsed_ms}"
    );
    assert!(peak_reserved <= DEFAULT_MAX_MANIFEST_MEMORY_BYTES);
    assert!(retained_reserved >= calc_retained);
    assert!(retained_reserved < peak_reserved);
    assert_eq!(budgeted.dirs().len(), 1_000);
    assert_eq!(budgeted.files().len(), 99_000);
    drop(budgeted);
    assert_eq!(shared_mgr.snapshot().reserved_manifest_memory_bytes, 0);
}
