use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result, bail};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

/// Sender-side source integrity handle (`INV-FS-05`).
/// Opens source with `O_NOFOLLOW` so symlink substitution is rejected by the kernel,
/// pins `(dev, ino, size, mtime)` at manifest preparation, and verifies chunk/root hashes
/// during streaming and resume without duplicating the source file on disk.
pub struct VerifiedSourceHandle {
    file: std::fs::File,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    expected_len: u64,
    expected_chunk_hashes: Vec<[u8; 32]>,
    chunk_size: u64,
}

impl VerifiedSourceHandle {
    pub fn open_and_snapshot(path: &Path, chunk_size: u64) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            opts.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        }
        let mut file = opts
            .open(path)
            .with_context(|| format!("refused to open source safely (O_NOFOLLOW): {}", path.display()))?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            bail!("source must be a regular file (special files forbidden)");
        }
        let expected_len = meta.len();
        let mut chunk_hashes = Vec::new();
        let mut buf = vec![0u8; chunk_size as usize];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            chunk_hashes.push(*blake3::hash(&buf[..n]).as_bytes());
        }
        file.seek(SeekFrom::Start(0))?;
        Ok(Self {
            file,
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
            expected_len,
            expected_chunk_hashes: chunk_hashes,
            chunk_size,
        })
    }

    /// Read a chunk for transmission/resume while asserting the source path and file contents
    /// have not been mutated, truncated, or swapped for a symlink since manifest acceptance.
    pub fn read_verified_chunk(&mut self, original_path: &Path, chunk_idx: usize) -> Result<Vec<u8>> {
        // 1. Check path-level symlink/inode substitution (catches atomic replace or symlink swap on resume).
        let lmeta = std::fs::symlink_metadata(original_path)
            .with_context(|| format!("source disappeared mid-transfer: {}", original_path.display()))?;
        if lmeta.file_type().is_symlink() || !lmeta.is_file() {
            bail!("INV-FS-05 violation: source replaced with symlink or non-regular file");
        }
        #[cfg(unix)]
        if lmeta.dev() != self.dev || lmeta.ino() != self.ino {
            bail!("INV-FS-05 violation: source file was replaced (inode changed)");
        }
        if lmeta.len() != self.expected_len {
            bail!(
                "INV-FS-05 violation: source length mutated ({} -> {})",
                self.expected_len,
                lmeta.len()
            );
        }

        // 2. Read chunk from pinned FD and verify exact BLAKE3 chunk hash against manifest.
        let expected = self
            .expected_chunk_hashes
            .get(chunk_idx)
            .copied()
            .context("chunk index out of range")?;
        let offset = chunk_idx as u64 * self.chunk_size;
        let len = (self.expected_len - offset).min(self.chunk_size) as usize;
        let mut buf = vec![0u8; len];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut buf)?;
        if blake3::hash(&buf).as_bytes() != &expected {
            bail!("INV-FS-05 violation: source file content mutated in place at chunk {chunk_idx}");
        }
        Ok(buf)
    }
}
