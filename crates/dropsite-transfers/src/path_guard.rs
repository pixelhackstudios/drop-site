use std::fmt;

use crate::TransferError;

pub const MAX_FILENAME_BYTES: usize = 255;
pub const MAX_REL_PATH_BYTES: usize = 4096;

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
    "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Windows treats superscript digits ¹ (U+00B9), ² (U+00B2), ³ (U+00B3) on COM/LPT as reserved.
const WINDOWS_SUPERSCRIPT_RESERVED: &[&str] = &["COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"];

const WINDOWS_FORBIDDEN_CHARS: &[char] = &['<', '>', ':', '"', '|', '?', '*'];

/// Strict single-segment `INV-FS-01` filename newtype. Rejects any hostile or cross-platform-unsafe
/// name; never silently rewrites wire filenames.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedFileName(String);

impl ValidatedFileName {
    pub fn parse(raw: &str) -> Result<Self, TransferError> {
        if raw.is_empty() {
            return Err(TransferError::InvalidFileName("filename is empty".into()));
        }
        if raw.len() > MAX_FILENAME_BYTES {
            return Err(TransferError::InvalidFileName(format!(
                "filename exceeds {MAX_FILENAME_BYTES} UTF-8 bytes ({})",
                raw.len()
            )));
        }
        if raw == "." || raw == ".." {
            return Err(TransferError::InvalidFileName(
                "dot traversal segment forbidden".into(),
            ));
        }
        if raw.contains('/') || raw.contains('\\') {
            return Err(TransferError::InvalidFileName(
                "path separators forbidden in filename segment".into(),
            ));
        }
        if raw.ends_with('.') || raw.ends_with(' ') {
            return Err(TransferError::InvalidFileName(
                "trailing dot or space forbidden".into(),
            ));
        }
        for ch in raw.chars() {
            if is_forbidden_char(ch) {
                return Err(TransferError::InvalidFileName(format!(
                    "forbidden character U+{:04X}",
                    ch as u32
                )));
            }
        }
        // Reject DropSite internal staging namespace (e.g. `.dropsite-staging`, `.dropsite-*`).
        let lower = raw.to_ascii_lowercase();
        if lower == ".dropsite-staging" || lower.starts_with(".dropsite-") {
            return Err(TransferError::InvalidFileName(
                "DropSite internal staging namespace is reserved".into(),
            ));
        }
        // Reject Windows reserved device names bare, with spaces before dot, or with any extension
        // (e.g., CON, CON.txt, "CON .txt", COM¹.log).
        let stem = raw.split('.').next().unwrap_or("").trim_end_matches(' ');
        let upper_stem = stem.to_uppercase();
        if WINDOWS_RESERVED.contains(&upper_stem.as_str())
            || WINDOWS_SUPERSCRIPT_RESERVED.contains(&upper_stem.as_str())
        {
            return Err(TransferError::InvalidFileName(
                "Windows reserved device name forbidden".into(),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn capacity_bytes(&self) -> usize {
        self.0.capacity()
    }

    /// Escaped representation safe for terminal prompts and diagnostic display.
    pub fn display_escaped(&self) -> String {
        sanitize_terminal_text(&self.0)
    }
}

impl fmt::Display for ValidatedFileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Strict multi-segment `INV-FS-01` relative path within a folder transfer (`/`-delimited).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedRelPath(String);

impl ValidatedRelPath {
    pub fn parse(raw: &str, max_depth: usize) -> Result<Self, TransferError> {
        if raw.is_empty() {
            return Err(TransferError::InvalidFileName(
                "relative path is empty".into(),
            ));
        }
        if raw.len() > MAX_REL_PATH_BYTES {
            return Err(TransferError::InvalidFileName(format!(
                "relative path exceeds {MAX_REL_PATH_BYTES} UTF-8 bytes ({})",
                raw.len()
            )));
        }
        if raw.starts_with('/') || raw.ends_with('/') {
            return Err(TransferError::InvalidFileName(
                "leading or trailing slash forbidden in relative path".into(),
            ));
        }
        if raw.contains('\\') {
            return Err(TransferError::InvalidFileName(
                "backslash separator forbidden in relative path".into(),
            ));
        }
        let mut depth = 0usize;
        for seg in raw.split('/') {
            depth += 1;
            if depth > max_depth {
                return Err(TransferError::InvalidFileName(format!(
                    "relative path depth exceeds limit ({max_depth})"
                )));
            }
            ValidatedFileName::parse(seg)?;
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn capacity_bytes(&self) -> usize {
        self.0.capacity()
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    pub fn depth(&self) -> usize {
        self.0.split('/').count()
    }

    pub fn parent(&self) -> Option<&str> {
        self.0.rsplit_once('/').map(|(p, _)| p)
    }

    pub fn file_name(&self) -> &str {
        self.0.rsplit_once('/').map_or(self.0.as_str(), |(_, n)| n)
    }

    pub fn display_escaped(&self) -> String {
        sanitize_terminal_text(&self.0)
    }
}

impl fmt::Display for ValidatedRelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Truncate `s` on a UTF-8 char boundary so its byte length is `<= max_bytes`, trimming any
/// newly exposed trailing `.` or ` ` so the result remains cross-platform valid.
pub(crate) fn truncate_utf8_clean(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s.trim_end_matches(['.', ' ']);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].trim_end_matches(['.', ' '])
}

/// Non-clobber collision candidate for regular files (preserves extension when room permits,
/// always strictly bounded to `<= 255` UTF-8 bytes and valid per `ValidatedFileName::parse`).
pub fn candidate_name(desired: &str, idx: u32) -> String {
    if idx == 0 {
        return desired.to_owned();
    }
    let suffix = format!(" ({idx})");
    match desired.rsplit_once('.') {
        Some((stem, ext))
            if !stem.is_empty() && suffix.len() + 1 + ext.len() < MAX_FILENAME_BYTES =>
        {
            let max_stem = MAX_FILENAME_BYTES - suffix.len() - 1 - ext.len();
            let base = truncate_utf8_clean(stem, max_stem);
            if !base.is_empty() {
                let cand = format!("{base}{suffix}.{ext}");
                if cand.len() <= MAX_FILENAME_BYTES && ValidatedFileName::parse(&cand).is_ok() {
                    return cand;
                }
            }
            // P1-08: When multibyte truncation leaves no valid stem alongside a long extension,
            // fall back to full-name truncation instead of prepending past 255 bytes.
            candidate_dir_name(desired, idx)
        }
        _ => candidate_dir_name(desired, idx),
    }
}

/// Non-clobber collision candidate for directories (never splits on `.`, strictly bounded to
/// `<= 255` UTF-8 bytes and valid per `ValidatedFileName::parse`).
pub fn candidate_dir_name(desired: &str, idx: u32) -> String {
    if idx == 0 {
        return desired.to_owned();
    }
    let suffix = format!(" ({idx})");
    let max_base = MAX_FILENAME_BYTES.saturating_sub(suffix.len());
    let base = truncate_utf8_clean(desired, max_base);
    let cand = if base.is_empty() {
        format!("folder{suffix}")
    } else {
        format!("{base}{suffix}")
    };
    if cand.len() <= MAX_FILENAME_BYTES && ValidatedFileName::parse(&cand).is_ok() {
        cand
    } else {
        format!("folder{suffix}")
    }
}

fn is_forbidden_char(ch: char) -> bool {
    let code = ch as u32;
    if code <= 0x1F || code == 0x7F || (0x80..=0x9F).contains(&code) {
        return true;
    }
    if matches!(
        code,
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    ) {
        return true;
    }
    WINDOWS_FORBIDDEN_CHARS.contains(&ch)
}

/// Sanitize arbitrary untrusted text before printing to a terminal, escaping control and bidi chars.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if ch.is_control()
            || matches!(
                code,
                0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
            )
        {
            use std::fmt::Write;
            let _ = write!(&mut out, "\\u{{{code:04X}}}");
        } else {
            out.push(ch);
        }
    }
    out
}
