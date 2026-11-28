use std::io::Write;

use dropsite_identity::DeviceId;
use dropsite_protocol::{BAO_CHUNK_GROUP_LOG, PROTOCOL_VERSION_V1, TransferId, TransferOffer};
use dropsite_transfers::{
    BudgetSnapshot, FreeSpaceProvider, MockFreeSpaceProvider, OsFreeSpaceProvider,
    PinnedSourceFile, ResourceBudgetManager, TransferBudgetConfig, ValidatedFileName,
    ValidatedSingleFileOffer, check_space_budget, expected_outboard_bytes, sanitize_terminal_text,
};

#[test]
fn test_hostile_filenames_rejected_including_superscript_bidi_and_staging_namespace() {
    let hostile = [
        "",
        ".",
        "..",
        "a/b.txt",
        "a\\b.txt",
        "/etc/passwd",
        "bad\0name.txt",
        "line\nbreak.txt",
        "c1\u{0085}ctrl.txt",
        "trojan\u{202E}gpj.exe",
        "isolate\u{2066}name.txt",
        "trail.",
        "trail ",
        "bad:ads.txt",
        "bad*glob.txt",
        "CON",
        "con.txt",
        "NUL.tar.gz",
        "COM1.log",
        "LPT9",
        "COM\u{00B9}",
        "com\u{00B2}.txt",
        "LPT\u{00B3}.bin",
        ".dropsite-staging",
        ".DROPSITE-STAGING",
        ".dropsite-temp",
    ];
    for name in hostile {
        assert!(
            ValidatedFileName::parse(name).is_err(),
            "expected hostile filename {name:?} to be rejected"
        );
    }
    let long = "a".repeat(256);
    assert!(ValidatedFileName::parse(&long).is_err());

    let ok = ValidatedFileName::parse("quarterly_report (2026).pdf").unwrap();
    assert_eq!(ok.as_str(), "quarterly_report (2026).pdf");
    assert_eq!(
        sanitize_terminal_text("ok\x1b[31m\u{202E}"),
        "ok\\u{001B}[31m\\u{202E}"
    );
}

#[test]
fn test_validated_offer_and_outboard_size_math() {
    let h_id = [0xAA; 32];
    let offer = TransferOffer {
        version: PROTOCOL_VERSION_V1,
        transfer_id: TransferId([0x11; 16]),
        file_name: "movie.mkv".into(),
        total_bytes: 100 * 1024 * 1024 * 1024, // 100 GiB (INV-PERF-01)
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let validated = ValidatedSingleFileOffer::validate(&h_id, &offer).unwrap();
    assert_eq!(validated.file_name.as_str(), "movie.mkv");
    assert_eq!(validated.total_bytes, offer.total_bytes);

    // 0-byte and <=16 KiB files require 0 outboard bytes; 100 GiB requires ~0.39% outboard.
    assert_eq!(expected_outboard_bytes(0), 0);
    assert_eq!(expected_outboard_bytes(16 * 1024), 0);
    let ob_256m = expected_outboard_bytes(256 * 1024 * 1024);
    assert!(
        ob_256m > 500_000 && ob_256m < 2_000_000,
        "unexpected 256MiB outboard: {ob_256m}"
    );
    let ob_100g = expected_outboard_bytes(100 * 1024 * 1024 * 1024);
    assert!(
        ob_100g > 350_000_000 && ob_100g < 450_000_000,
        "unexpected 100GiB outboard: {ob_100g}"
    );
}

#[test]
fn test_resource_budget_caps_and_raii_drop_cleanup() {
    let cfg = TransferBudgetConfig {
        max_connections: 2,
        max_pre_offer_streams: 2,
        max_pre_offer_streams_per_peer: 1,
        max_pending_offers: 2,
        max_pending_offers_per_peer: 1,
        max_concurrent_transfers: 1,
        max_stream_buffer_bytes: 1024,
        max_staging_bytes: 5000,
        max_outboard_bytes: 500,
        min_free_space_bytes: 1000,
        max_hash_workers: 1,
        max_open_files: 1,
        ..TransferBudgetConfig::default()
    };
    let mgr = ResourceBudgetManager::new(cfg);
    let p1 = DeviceId::from_ed25519_bytes([1; 32]);
    let p2 = DeviceId::from_ed25519_bytes([2; 32]);

    {
        let _c1 = mgr.try_acquire_connection().unwrap();
        let _c2 = mgr.try_acquire_connection().unwrap();
        assert!(mgr.try_acquire_connection().is_err());

        let _s1 = mgr.try_acquire_pre_offer_stream(p1).unwrap();
        assert!(
            mgr.try_acquire_pre_offer_stream(p1).is_err(),
            "per-peer stream cap"
        );
        let _s2 = mgr.try_acquire_pre_offer_stream(p2).unwrap();
        assert!(
            mgr.try_acquire_pre_offer_stream(p2).is_err(),
            "global stream cap"
        );

        let _o1 = mgr.try_acquire_pending_offer(p1).unwrap();
        assert!(
            mgr.try_acquire_pending_offer(p1).is_err(),
            "per-peer offer cap"
        );
        let _o2 = mgr.try_acquire_pending_offer(p2).unwrap();

        let _t1 = mgr.try_acquire_active_transfer().unwrap();
        assert!(mgr.try_acquire_active_transfer().is_err());

        let _st = mgr.try_reserve_staging_bytes(4000).unwrap();
        assert!(mgr.try_reserve_staging_bytes(1001).is_err());

        let _ob = mgr.try_reserve_outboard_bytes(500).unwrap();
        assert!(mgr.try_reserve_outboard_bytes(1).is_err());

        let _buf = mgr.try_reserve_buffer_bytes(1024).unwrap();
        assert!(mgr.try_reserve_buffer_bytes(1).is_err());

        let _hw = mgr.try_acquire_hash_worker().unwrap();
        assert!(mgr.try_acquire_hash_worker().is_err());

        let _fd = mgr.try_acquire_open_file().unwrap();
        assert!(mgr.try_acquire_open_file().is_err());
    }

    // All RAII permits dropped -> every counter MUST return to zero.
    assert_eq!(mgr.snapshot(), BudgetSnapshot::default());
}

#[test]
fn test_free_space_budget_and_os_query() {
    let mock = MockFreeSpaceProvider::new(10_000);
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(mock.available_bytes(tmp.path()).unwrap(), 10_000);
    assert!(check_space_budget(10_000, 4_000, 2_000, 4_000).is_ok());
    assert!(check_space_budget(10_000, 4_001, 2_000, 4_000).is_err());
    assert!(check_space_budget(10_000, u64::MAX, 1, 100).is_err());

    let os_avail = OsFreeSpaceProvider.available_bytes(tmp.path()).unwrap();
    assert!(os_avail > 0, "tempdir should report non-zero free space");

    // Coordinated staging + outboard reservations sharing a filesystem cannot exceed free-space floor.
    let mgr = ResourceBudgetManager::new(TransferBudgetConfig {
        min_free_space_bytes: 1_000,
        max_staging_bytes: 0,
        max_outboard_bytes: 0,
        ..Default::default()
    });
    let _st = mgr
        .try_reserve_staging_with_space(6_000, 10_000, true)
        .unwrap();
    assert!(
        mgr.try_reserve_outboard_with_space(3_500, 10_000, true)
            .is_err(),
        "shared-FS outboard + staging (9500 + 1000 floor > 10000) must be rejected"
    );
    let _ob = mgr
        .try_reserve_outboard_with_space(3_000, 10_000, true)
        .unwrap();
    assert!(mgr.try_reserve_staging_with_space(1, 10_000, true).is_err());
    drop((_st, _ob));
    assert_eq!(mgr.snapshot(), BudgetSnapshot::default());
}

#[test]
fn restored_staging_counts_quota_without_double_counting_allocated_free_space() {
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig {
        max_staging_bytes: 100,
        min_free_space_bytes: 0,
        min_free_inodes: 0,
        ..Default::default()
    });
    let retained = budgets.try_restore_staging_reservation(80, 8).unwrap();
    assert_eq!(budgets.snapshot().reserved_staging_bytes, 80);
    assert_eq!(budgets.snapshot().retained_staging_bytes, 80);
    let fresh = budgets
        .try_reserve_staging_and_inodes(20, 1, 20, Some(1), false)
        .unwrap();
    assert!(
        budgets
            .try_reserve_staging_and_inodes(1, 1, 20, Some(1), false)
            .is_err()
    );
    drop(fresh);
    let active = retained.activate();
    assert_eq!(budgets.snapshot().retained_staging_bytes, 0);
    assert_eq!(budgets.snapshot().reserved_staging_bytes, 80);
    drop(active);
    assert_eq!(budgets.snapshot(), BudgetSnapshot::default());
}

#[test]
fn test_pre_offer_source_pinning_detects_replacement_mutation_and_rejects_dir() {
    let dir = tempfile::tempdir().unwrap();
    let mgr = ResourceBudgetManager::new(TransferBudgetConfig::default());

    // Directory MUST be rejected and release OpenFilePermit.
    let permit = mgr.try_acquire_open_file().unwrap();
    assert!(PinnedSourceFile::open(dir.path(), permit).is_err());
    assert_eq!(mgr.snapshot().active_open_files, 0);

    // Regular file opens cleanly and passes unchanged verification.
    let file_path = dir.path().join("doc.txt");
    std::fs::write(&file_path, b"exact-original-bytes").unwrap();
    let permit = mgr.try_acquire_open_file().unwrap();
    let pinned = PinnedSourceFile::open(&file_path, permit).unwrap();
    assert_eq!(pinned.total_bytes(), 20);
    assert_eq!(mgr.snapshot().active_open_files, 1);
    assert!(pinned.verify_unchanged(&file_path).is_ok());

    // Atomic replacement with a DIFFERENT file of IDENTICAL length MUST be detected!
    let alt_path = dir.path().join("replacement.tmp");
    std::fs::write(&alt_path, b"DIFFERENT-SAME-SIZE!").unwrap();
    std::fs::rename(&alt_path, &file_path).unwrap();
    assert!(
        pinned.verify_unchanged(&file_path).is_err(),
        "same-size replacement file must fail source integrity check"
    );
    drop(pinned);
    assert_eq!(mgr.snapshot().active_open_files, 0);

    // In-place length mutation MUST be detected.
    let mut_path = dir.path().join("mutate.bin");
    std::fs::write(&mut_path, b"123456").unwrap();
    let pinned2 = PinnedSourceFile::open(&mut_path, mgr.try_acquire_open_file().unwrap()).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&mut_path)
        .unwrap();
    f.write_all(b"789").unwrap();
    drop(f);
    assert!(pinned2.verify_unchanged(&mut_path).is_err());
    drop(pinned2);
    assert_eq!(mgr.snapshot().active_open_files, 0);
}

#[cfg(unix)]
#[test]
fn test_unix_fifo_and_symlink_rejected_immediately_without_blocking() {
    use std::os::unix::fs::symlink;
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let mgr = ResourceBudgetManager::new(TransferBudgetConfig::default());

    // 1. Symlink source rejected immediately.
    let real_file = dir.path().join("real.txt");
    std::fs::write(&real_file, b"hello").unwrap();
    let link_path = dir.path().join("link.txt");
    symlink(&real_file, &link_path).unwrap();
    assert!(PinnedSourceFile::open(&link_path, mgr.try_acquire_open_file().unwrap()).is_err());
    assert_eq!(mgr.snapshot().active_open_files, 0);

    // 2. Named pipe (FIFO) with NO writer MUST reject immediately (never hang!) and release permit.
    let fifo_path = dir.path().join("hang.fifo");
    super::create_fifo(&fifo_path);

    let t0 = Instant::now();
    let res = PinnedSourceFile::open(&fifo_path, mgr.try_acquire_open_file().unwrap());
    assert!(
        res.is_err(),
        "FIFO must be rejected as unsupported source type"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "opening FIFO blocked for {:?}",
        t0.elapsed()
    );
    assert_eq!(
        mgr.snapshot().active_open_files,
        0,
        "OpenFilePermit leaked on FIFO rejection"
    );

    // 3. Mid-offer symlink swap after pinning MUST be detected.
    let swap_path = dir.path().join("swap.txt");
    std::fs::write(&swap_path, b"secret-v1").unwrap();
    let pinned = PinnedSourceFile::open(&swap_path, mgr.try_acquire_open_file().unwrap()).unwrap();
    std::fs::remove_file(&swap_path).unwrap();
    symlink(&real_file, &swap_path).unwrap();
    assert!(pinned.verify_unchanged(&swap_path).is_err());
    drop(pinned);
    assert_eq!(mgr.snapshot().active_open_files, 0);
}
