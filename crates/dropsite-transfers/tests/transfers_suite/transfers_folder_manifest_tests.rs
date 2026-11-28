use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, MAX_MANIFEST_CHUNK_BYTES, PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    BudgetedFolderManifest, CanonicalManifestEncoder, ENCODER_SCRATCH_BYTES, MAX_FILENAME_BYTES,
    ManifestFileEntry, ResourceBudgetManager, StreamingManifestDecoder, TransferBudgetConfig,
    UNICODE_CASEFOLD_POLICY_VERSION, ValidatedFileName, ValidatedFolderOffer, ValidatedRelPath,
    candidate_dir_name, candidate_name, canonical_caseless_key, compute_manifest_digest,
};

fn decode_manifest_via_chunks(
    root: &str,
    dirs: &[&str],
    files: &[(&str, u64)],
    chunk_size: usize,
) -> Result<BudgetedFolderManifest, dropsite_transfers::TransferError> {
    let cfg = TransferBudgetConfig::default();
    let root_name = ValidatedFileName::parse(root)?;
    let v_dirs: Vec<ValidatedRelPath> = dirs
        .iter()
        .map(|d| ValidatedRelPath::parse(d, cfg.max_folder_depth))
        .collect::<Result<_, _>>()?;
    let v_files: Vec<ManifestFileEntry> = files
        .iter()
        .map(|(p, sz)| {
            Ok(ManifestFileEntry {
                path: ValidatedRelPath::parse(p, cfg.max_folder_depth)?,
                size: *sz,
            })
        })
        .collect::<Result<_, dropsite_transfers::TransferError>>()?;

    let enc_budgets = ResourceBudgetManager::new(cfg.clone());
    let (manifest_bytes, hash) =
        compute_manifest_digest(&root_name, &v_dirs, &v_files, &enc_budgets)?;
    assert_eq!(enc_budgets.snapshot().reserved_manifest_memory_bytes, 0);

    let total_bytes: u64 = files.iter().map(|(_, s)| *s).sum();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x11; 16]),
        root_name: root.to_owned(),
        file_count: files.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes,
        manifest_bytes,
        manifest_hash: hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let h_session = [0x22; 32];
    let validated = ValidatedFolderOffer::validate(&h_session, &offer, &cfg)?;
    let dec_budgets = ResourceBudgetManager::new(cfg);
    let mut dec = StreamingManifestDecoder::new(validated, dec_budgets.clone())?;
    let mut enc = CanonicalManifestEncoder::new(
        &root_name,
        &v_dirs,
        &v_files,
        enc_budgets.clone(),
        chunk_size,
    )?;
    assert_eq!(
        enc_budgets.snapshot().reserved_manifest_memory_bytes,
        ENCODER_SCRATCH_BYTES
    );

    let mut expected_seq = 0u64;
    let mut saw_last = false;
    while let Some(chunk) = enc.next_chunk()? {
        assert_eq!(chunk.seq(), expected_seq);
        assert!(!saw_last);
        assert_eq!(
            enc_budgets.snapshot().reserved_manifest_memory_bytes,
            ENCODER_SCRATCH_BYTES + chunk.accounted_bytes()
        );
        expected_seq += 1;
        saw_last = chunk.is_last();
        dec.push_chunk(chunk.data())?;
        drop(chunk);
        assert_eq!(
            enc_budgets.snapshot().reserved_manifest_memory_bytes,
            ENCODER_SCRATCH_BYTES
        );
    }
    assert!(saw_last);
    assert_eq!(enc.emitted_bytes(), manifest_bytes);
    assert_eq!(enc.finalize_hash(), hash);
    drop(enc);
    assert_eq!(enc_budgets.snapshot().reserved_manifest_memory_bytes, 0);

    let budgeted = dec.finish()?;
    assert!(budgeted.accounted_bytes() >= budgeted.calculated_retained_bytes());
    assert_eq!(
        dec_budgets.snapshot().reserved_manifest_memory_bytes,
        budgeted.accounted_bytes()
    );
    Ok(budgeted)
}

#[test]
fn test_unicode_d145_canonical_caseless_matching_vectors() {
    assert_eq!(
        UNICODE_CASEFOLD_POLICY_VERSION,
        "Unicode-18.0.0-D145-ICU4X-2.4.0"
    );
    assert_eq!(
        canonical_caseless_key("σ.txt"),
        canonical_caseless_key("ς.txt")
    );
    assert_eq!(
        canonical_caseless_key("σ.txt"),
        canonical_caseless_key("Σ.txt")
    );
    assert_eq!(
        canonical_caseless_key("S.txt"),
        canonical_caseless_key("ſ.txt")
    );
    assert_eq!(
        canonical_caseless_key("Straße.txt"),
        canonical_caseless_key("STRASSE.txt")
    );
    assert_eq!(
        canonical_caseless_key("STRAẞE.txt"),
        canonical_caseless_key("strasse.txt")
    );
    assert_eq!(
        canonical_caseless_key("caf\u{00E9}.txt"),
        canonical_caseless_key("cafe\u{0301}.txt")
    );
    assert_eq!(
        canonical_caseless_key("CAF\u{00C9}.txt"),
        canonical_caseless_key("cafe\u{0301}.txt")
    );
    assert_eq!(
        canonical_caseless_key("\u{0390}.txt"),
        canonical_caseless_key("\u{03B9}\u{0308}\u{0301}.txt")
    );
}

#[test]
fn test_whole_tree_manifest_accepts_valid_and_empty_dirs_across_fragmented_chunks() {
    let m = decode_manifest_via_chunks(
        "My.Project",
        &["photos", "photos/2026", "photos/empty"],
        &[("README.md", 128), ("photos/2026/holiday.jpg", 4096)],
        7,
    )
    .unwrap();
    assert_eq!(m.dirs().len(), 3);
    assert_eq!(m.files().len(), 2);
    assert_eq!(m.total_bytes(), 4224);

    // Tight encoder budget rejects encoder/chunk allocation cleanly without leaks.
    let tiny_enc_mgr = ResourceBudgetManager::new(TransferBudgetConfig {
        max_manifest_memory_bytes: ENCODER_SCRATCH_BYTES - 1,
        ..TransferBudgetConfig::default()
    });
    assert!(compute_manifest_digest(m.root_name(), m.dirs(), m.files(), &tiny_enc_mgr).is_err());
    assert!(
        CanonicalManifestEncoder::new(
            m.root_name(),
            m.dirs(),
            m.files(),
            tiny_enc_mgr.clone(),
            1024
        )
        .is_err()
    );
    assert_eq!(tiny_enc_mgr.snapshot().reserved_manifest_memory_bytes, 0);

    // Completely empty root folder (0 dirs, 0 files) across 1-byte and max-chunk encoders.
    let empty = decode_manifest_via_chunks("EmptyFolder", &[], &[], 1).unwrap();
    assert!(empty.dirs().is_empty());
    assert!(empty.files().is_empty());
    assert_eq!(empty.total_bytes(), 0);
    let empty_max =
        decode_manifest_via_chunks("EmptyFolder", &[], &[], MAX_MANIFEST_CHUNK_BYTES).unwrap();
    assert_eq!(empty.manifest_hash(), empty_max.manifest_hash());
}

#[test]
fn test_manifest_rejects_unicode_case_prefix_ordering_parent_and_hostile_paths() {
    for bad in [
        "photos/../secret.txt",
        "/etc/passwd",
        "photos/holiday/",
        "photos\\holiday.jpg",
        "photos//holiday.jpg",
        "photos/CON.txt",
        "photos/CON .txt",
        "photos/NUL   .tar.gz",
        "photos/.dropsite-staging",
        "photos/bad\u{202E}name.txt",
        "photos/trail ",
        "photos/trail.",
    ] {
        assert!(
            ValidatedRelPath::parse(bad, 64).is_err(),
            "expected rejection for `{bad}`"
        );
    }
    let deep = (0..65)
        .map(|i| format!("d{i}"))
        .collect::<Vec<_>>()
        .join("/");
    assert!(ValidatedRelPath::parse(&deep, 64).is_err());

    assert!(
        decode_manifest_via_chunks("root", &[], &[("README.txt", 1), ("Readme.txt", 1)], 64)
            .is_err()
    );
    assert!(decode_manifest_via_chunks("root", &[], &[("ς.txt", 1), ("σ.txt", 1)], 64).is_err());
    assert!(decode_manifest_via_chunks("root", &[], &[("S.txt", 1), ("ſ.txt", 1)], 64).is_err());
    assert!(
        decode_manifest_via_chunks("root", &[], &[("STRASSE.txt", 1), ("Straße.txt", 1)], 64)
            .is_err()
    );
    assert!(
        decode_manifest_via_chunks(
            "root",
            &[],
            &[("cafe\u{0301}.txt", 1), ("caf\u{00E9}.txt", 1)],
            64
        )
        .is_err()
    );
    assert!(
        decode_manifest_via_chunks("root", &["photos", "photos/2026"], &[("photos", 10)], 64)
            .is_err()
    );
    assert!(decode_manifest_via_chunks("root", &["photos"], &[("Photos", 10)], 64).is_err());
    assert!(decode_manifest_via_chunks("root", &[], &[("photos/holiday.jpg", 10)], 64).is_err());
    assert!(decode_manifest_via_chunks("root", &[], &[("b.txt", 1), ("a.txt", 1)], 64).is_err());
}

#[test]
fn test_collision_suffixing_respects_dir_dots_and_255_byte_limit() {
    assert_eq!(candidate_dir_name("Photos", 1), "Photos (1)");
    assert_eq!(candidate_dir_name("Project.v1", 1), "Project.v1 (1)");
    assert_eq!(candidate_dir_name("Backup.2026", 2), "Backup.2026 (2)");

    let long_dir = "a".repeat(MAX_FILENAME_BYTES);
    let suffixed_dir = candidate_dir_name(&long_dir, 10_000);
    assert!(suffixed_dir.len() <= MAX_FILENAME_BYTES);
    assert!(ValidatedFileName::parse(&suffixed_dir).is_ok());

    let long_utf8 = "é".repeat(127);
    let suffixed_utf8 = candidate_dir_name(&long_utf8, 42);
    assert!(suffixed_utf8.len() <= MAX_FILENAME_BYTES);
    assert!(ValidatedFileName::parse(&suffixed_utf8).is_ok());

    let long_file = format!("{}.txt", "b".repeat(MAX_FILENAME_BYTES - 4));
    let suffixed_file = candidate_name(&long_file, 10_000);
    assert!(suffixed_file.len() <= MAX_FILENAME_BYTES);
    assert!(suffixed_file.ends_with(".txt"));
    assert!(ValidatedFileName::parse(&suffixed_file).is_ok());

    for edge in [
        format!("é.{}", "x".repeat(249)),
        format!("😀.{}", "x".repeat(247)),
    ] {
        assert!(ValidatedFileName::parse(&edge).is_ok());
        for idx in [1u32, 99, 10_000] {
            let cand = candidate_name(&edge, idx);
            assert!(
                cand.len() <= MAX_FILENAME_BYTES,
                "P1-08: candidate `{cand}` len {} > {MAX_FILENAME_BYTES}",
                cand.len()
            );
            assert!(ValidatedFileName::parse(&cand).is_ok());
        }
    }
}
