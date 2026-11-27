#![forbid(unsafe_code)]

use std::collections::HashSet;

use anyhow::{Result, bail};
use unicode_normalization::UnicodeNormalization;

const MAX_SEGMENT_BYTES: usize = 255;
const MAX_PATH_DEPTH: usize = 64;
const MAX_PATH_BYTES: usize = 2048;

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
    "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

const WINDOWS_FORBIDDEN_CHARS: &[char] = &['<', '>', ':', '"', '|', '?', '*'];

/// Strict INV-FS-01 wire relative-path validator. Rejects on any violation; never silently rewrites.
pub fn validate_wire_path(path: &str) -> Result<Vec<&str>> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        bail!("invalid path length: {}", path.len());
    }
    if path.starts_with('/') || path.ends_with('/') {
        bail!("path must be strictly relative without leading/trailing '/': {path:?}");
    }
    if path.contains('\\') {
        bail!("Windows backslash separator forbidden in wire paths: {path:?}");
    }
    if path.contains('\0') {
        bail!("NUL byte forbidden in wire path");
    }

    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > MAX_PATH_DEPTH {
        bail!("path exceeds max depth ({MAX_PATH_DEPTH}): {path:?}");
    }

    for seg in &segments {
        validate_segment(seg)?;
    }
    Ok(segments)
}

fn validate_segment(seg: &str) -> Result<()> {
    if seg.is_empty() {
        bail!("empty path segment (double slash) forbidden");
    }
    if seg == "." || seg == ".." {
        bail!("dot traversal segment forbidden: {seg:?}");
    }
    if seg.len() > MAX_SEGMENT_BYTES {
        bail!("segment exceeds {MAX_SEGMENT_BYTES} UTF-8 bytes");
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        bail!("trailing dot or space forbidden (Windows compatibility): {seg:?}");
    }
    for ch in seg.chars() {
        let code = ch as u32;
        if code <= 0x1F || code == 0x7F {
            bail!("ASCII control character forbidden in path segment: U+{code:04X}");
        }
        if WINDOWS_FORBIDDEN_CHARS.contains(&ch) {
            bail!("Windows-forbidden character '{ch}' in path segment: {seg:?}");
        }
    }
    // Reject Windows reserved device names bare OR with any extension (e.g., CON, CON.txt, NUL.tar.gz).
    let stem = seg.split('.').next().unwrap_or("");
    let upper = stem.to_ascii_uppercase();
    if WINDOWS_RESERVED.contains(&upper.as_str()) {
        bail!("Windows reserved device name forbidden: {seg:?}");
    }
    Ok(())
}

/// Validate a full manifest of file paths for syntax, case/Unicode NFC collisions,
/// and file/directory prefix collisions (e.g., `foo/bar` and `foo/bar/baz`).
pub fn validate_manifest_paths(paths: &[&str]) -> Result<()> {
    let mut normalized_files: HashSet<String> = HashSet::new();
    let mut normalized_dirs: HashSet<String> = HashSet::new();

    for raw in paths {
        let segs = validate_wire_path(raw)?;
        let norm_segs: Vec<String> = segs
            .iter()
            .map(|s| s.nfc().collect::<String>().to_lowercase())
            .collect();
        let full_norm = norm_segs.join("/");

        if !normalized_files.insert(full_norm.clone()) {
            bail!("manifest collision (exact, case, or Unicode NFC/NFD): {raw:?}");
        }
        // Check if this file collides with an already-seen directory prefix.
        if normalized_dirs.contains(&full_norm) {
            bail!("file/directory prefix collision: {raw:?}");
        }
        // Record every ancestor directory and verify no ancestor was already declared as a file.
        for depth in 1..norm_segs.len() {
            let prefix = norm_segs[..depth].join("/");
            if normalized_files.contains(&prefix) {
                bail!("file/directory prefix collision at ancestor {prefix:?} for {raw:?}");
            }
            normalized_dirs.insert(prefix);
        }
    }
    Ok(())
}
