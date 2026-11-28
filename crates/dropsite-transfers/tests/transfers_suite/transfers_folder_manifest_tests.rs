use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderOffer, PROTOCOL_VERSION_V2, TransferId,
};
use dropsite_transfers::{
    MAX_FILENAME_BYTES, ManifestFileEntry, ResourceBudgetManager, StreamingManifestDecoder,
    TransferBudgetConfig, UNICODE_CASEFOLD_POLICY_VERSION, ValidatedFileName, ValidatedFolderOffer,
    ValidatedRelPath, canonical_caseless_key, candidate_dir_name, candidate_name,
    encode_canonical_manifest,
};

fn decode_manifest_via_chunks(
    root: &str,
    dirs: &[&str],
    files: &[(&str, u64)],
    chunk_size: usize,
) -> Result<dropsite_transfers::CanonicalFolderManifest, dropsite_transfers::TransferError> {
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
    let (bytes, hash) = encode_canonical_manifest(&root_name, &v_dirs, &v_files, &cfg)?;
    let total_bytes: u64 = files.iter().map(|(_, s)| *s).sum();
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x11; 16]),
        root_name: root.to_owned(),
        file_count: files.len() as u64,
        dir_count: dirs.len() as u64,
        total_bytes,
        manifest_bytes: bytes.len() as u64,
        manifest_hash: hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let h_session = [0x22; 32];
    let validated = ValidatedFolderOffer::validate(&h_session, &offer, &cfg)?;
    let budgets = ResourceBudgetManager::new(cfg);
    let mut dec = StreamingManifestDecoder::new(validated, budgets.clone())?;
    for chunk in bytes.chunks(chunk_size) {
        dec.push_chunk(chunk)?;
    }
    let (manifest, permits) = dec.finish()?;
    drop(permits);
    assert_eq!(budgets.snapshot().reserved_manifest_memory_bytes, 0);
    Ok(manifest)
}

#[test]
fn test_unicode_d145_canonical_caseless_matching_vectors() {
    assert_eq!(UNICODE_CASEFOLD_POLICY_VERSION, "Unicode-18.0.0-D145-ICU4X-2.4.0");
    // Greek sigma variants (medial σ, final ς, uppercase Σ).
    assert_eq!(canonical_caseless_key("σ.txt"), canonical_caseless_key("ς.txt"));
    assert_eq!(canonical_caseless_key("σ.txt"), canonical_caseless_key("Σ.txt"));
    // Latin long S (ſ U+017F) vs S/s.
    assert_eq!(canonical_caseless_key("S.txt"), canonical_caseless_key("ſ.txt"));
    // Multi-character full case folding (ß / ẞ -> ss).
    assert_eq!(canonical_caseless_key("Straße.txt"), canonical_caseless_key("STRASSE.txt"));
    assert_eq!(canonical_caseless_key("STRAẞE.txt"), canonical_caseless_key("strasse.txt"));
    // NFC vs NFD canonical equivalence (café).
    assert_eq!(canonical_caseless_key("caf\u{00E9}.txt"), canonical_caseless_key("cafe\u{0301}.txt"));
    assert_eq!(canonical_caseless_key("CAF\u{00C9}.txt"), canonical_caseless_key("cafe\u{0301}.txt"));
    // D145 canonical combining order (Greek iota with dialytika and tonos U+0390).
    assert_eq!(
        canonical_caseless_key("\u{0390}.txt"),
        canonical_caseless_key("\u{03B9}\u{0308}\u{0301}.txt")
    );
}

#[test]
fn test_whole_tree_manifest_accepts_valid_and_empty_dirs_across_fragmented_chunks() {
    // Nested files + empty directory decoded with 7-byte fragmented chunks.
    let m = decode_manifest_via_chunks(
        "My.Project",
        &["photos", "photos/2026", "photos/empty"],
        &[("README.md", 128), ("photos/2026/holiday.jpg", 4096)],
        7,
    )
    .unwrap();
    assert_eq!(m.dirs.len(), 3);
    assert_eq!(m.files.len(), 2);
    assert_eq!(m.total_bytes, 4224);

    // Completely empty root folder (0 dirs, 0 files).
    let empty = decode_manifest_via_chunks("EmptyFolder", &[], &[], 1).unwrap();
    assert!(empty.dirs.is_empty());
    assert!(empty.files.is_empty());
    assert_eq!(empty.total_bytes, 0);
}

#[test]
fn test_manifest_rejects_unicode_case_prefix_ordering_parent_and_hostile_paths() {
    // Hostile segment & relative path cases.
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
        assert!(ValidatedRelPath::parse(bad, 64).is_err(), "expected rejection for `{bad}`");
    }
    // Depth limit enforced.
    let deep = (0..65).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/");
    assert!(ValidatedRelPath::parse(&deep, 64).is_err());

    // Case collision: Readme.txt vs README.txt (in UTF-8 order: 'R','E' < 'R','e').
    assert!(decode_manifest_via_chunks("root", &[], &[("README.txt", 1), ("Readme.txt", 1)], 64).is_err());
    // Unicode Greek sigma collision (σ U+03C3 vs ς U+03C2).
    assert!(decode_manifest_via_chunks("root", &[], &[("ς.txt", 1), ("σ.txt", 1)], 64).is_err());
    // Latin long S collision (S vs ſ).
    assert!(decode_manifest_via_chunks("root", &[], &[("S.txt", 1), ("ſ.txt", 1)], 64).is_err());
    // Multi-char ß vs STRASSE collision.
    assert!(decode_manifest_via_chunks("root", &[], &[("STRASSE.txt", 1), ("Straße.txt", 1)], 64).is_err());
    // NFC vs NFD collision.
    assert!(decode_manifest_via_chunks("root", &[], &[("cafe\u{0301}.txt", 1), ("caf\u{00E9}.txt", 1)], 64).is_err());
    // File/dir prefix collision (file `photos` + dir `photos/2026`).
    assert!(decode_manifest_via_chunks("root", &["photos", "photos/2026"], &[("photos", 10)], 64).is_err());
    // Case-folded file/dir collision (`Photos` file + `photos` dir).
    assert!(decode_manifest_via_chunks("root", &["photos"], &[("Photos", 10)], 64).is_err());
    // Missing declared parent directory.
    assert!(decode_manifest_via_chunks("root", &[], &[("photos/holiday.jpg", 10)], 64).is_err());
    // Non-canonical unsorted file order.
    assert!(decode_manifest_via_chunks("root", &[], &[("b.txt", 1), ("a.txt", 1)], 64).is_err());
}

#[test]
fn test_collision_suffixing_respects_dir_dots_and_255_byte_limit() {
    assert_eq!(candidate_dir_name("Photos", 1), "Photos (1)");
    assert_eq!(candidate_dir_name("Project.v1", 1), "Project.v1 (1)");
    assert_eq!(candidate_dir_name("Backup.2026", 2), "Backup.2026 (2)");

    // Max-length 255-byte folder & file names remain <= 255 bytes and valid after suffixing.
    let long_dir = "a".repeat(MAX_FILENAME_BYTES);
    let suffixed_dir = candidate_dir_name(&long_dir, 10_000);
    assert!(suffixed_dir.len() <= MAX_FILENAME_BYTES);
    assert!(ValidatedFileName::parse(&suffixed_dir).is_ok());

    let long_utf8 = "é".repeat(127); // 254 UTF-8 bytes
    let suffixed_utf8 = candidate_dir_name(&long_utf8, 42);
    assert!(suffixed_utf8.len() <= MAX_FILENAME_BYTES);
    assert!(ValidatedFileName::parse(&suffixed_utf8).is_ok());

    let long_file = format!("{}.txt", "b".repeat(MAX_FILENAME_BYTES - 4));
    let suffixed_file = candidate_name(&long_file, 10_000);
    assert!(suffixed_file.len() <= MAX_FILENAME_BYTES);
    assert!(suffixed_file.ends_with(".txt"));
    assert!(ValidatedFileName::parse(&suffixed_file).is_ok());
}
