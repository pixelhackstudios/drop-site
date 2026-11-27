use std::fmt;

use crate::TransferError;

pub const MAX_FILENAME_BYTES: usize = 255;

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
    "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Windows treats superscript digits ¹ (U+00B9), ² (U+00B2), ³ (U+00B3) on COM/LPT as reserved.
const WINDOWS_SUPERSCRIPT_RESERVED: &[&str] = &["COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"];

const WINDOWS_FORBIDDEN_CHARS: &[char] = &['<', '>', ':', '"', '|', '?', '*'];

/// Strict single-file `INV-FS-01` filename newtype. Rejects any hostile or cross-platform-unsafe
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
                "path separators forbidden in single-file filename".into(),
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
        // Reject Windows reserved device names bare or with any extension (e.g., CON, CON.txt, COM¹.log).
        let stem = raw.split('.').next().unwrap_or("");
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

fn is_forbidden_char(ch: char) -> bool {
    let code = ch as u32;
    // NUL, ASCII C0 controls, DEL, and Unicode C1 controls (U+0080..=U+009F).
    if code <= 0x1F || code == 0x7F || (0x80..=0x9F).contains(&code) {
        return true;
    }
    // Unicode bidirectional override/isolate/mark controls (prevents Trojan-Source spoofing).
    if matches!(
        code,
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    ) {
        return true;
    }
    WINDOWS_FORBIDDEN_CHARS.contains(&ch)
}

/// Sanitize arbitrary untrusted text (e.g. peer labels or filenames) before printing to a terminal,
/// replacing any control or bidi characters with explicit Unicode escapes.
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
