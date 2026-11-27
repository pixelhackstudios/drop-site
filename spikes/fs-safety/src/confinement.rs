use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use cap_std::ambient_authority;
use cap_std::fs::Dir;

const MAX_COLLISION_SUFFIXES: u32 = 10_000;

/// Sync directory metadata so newly created/renamed directory entries become crash-durable on Linux/Unix.
pub fn sync_dir(path: &Path) -> Result<()> {
    let dir = std::fs::File::open(path)
        .with_context(|| format!("open directory for metadata sync: {}", path.display()))?;
    dir.sync_all()
        .with_context(|| format!("sync directory metadata: {}", path.display()))?;
    Ok(())
}

/// Capability-confined receive directory using `cap_std::fs::Dir`.
/// Guarantees path resolution cannot escape `receive_root` via symlinks or `..`.
pub struct ConfinedReceiveRoot {
    root_path: PathBuf,
    root_dir: Dir,
}

impl ConfinedReceiveRoot {
    pub fn open(root: &Path) -> Result<Self> {
        std::fs::create_dir_all(root)?;
        let staging = root.join(".dropsite-staging");
        std::fs::create_dir_all(&staging)?;
        let root_dir = Dir::open_ambient_dir(root, ambient_authority())
            .with_context(|| format!("open confined receive root {}", root.display()))?;
        Ok(Self {
            root_path: root.to_path_buf(),
            root_dir,
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub fn root_dir(&self) -> &Dir {
        &self.root_dir
    }

    /// Create and write a file strictly inside `.dropsite-staging/<transfer_id>/<rel_path>`.
    /// Kernel-enforced `cap-std` resolution rejects symlink escapes out of `root_dir`.
    pub fn create_staged_file(&self, transfer_id: &str, rel_path: &str) -> Result<cap_std::fs::File> {
        let rel = Path::new(".dropsite-staging").join(transfer_id).join(rel_path);
        if let Some(parent) = rel.parent() {
            self.root_dir.create_dir_all(parent)?;
        }
        let f = self
            .root_dir
            .create(&rel)
            .with_context(|| format!("confined create staged file: {}", rel.display()))?;
        Ok(f)
    }

    /// Atomically move `staged_rel` (relative to `root_dir`) to a non-clobbering destination name
    /// inside `root_dir`, then sync `root_dir` metadata.
    ///
    /// - Linux: `renameat2(dirfd, src, dirfd, dst, RENAME_NOREPLACE)` works for both files & dirs.
    /// - Fails safely if `ENOSYS`/`EINVAL` (never falls back to clobbering `rename()`).
    pub fn finalize_no_clobber(&self, staged_rel: &str, desired_name: &str) -> Result<String> {
        let mut candidate = desired_name.to_owned();
        for attempt in 0..=MAX_COLLISION_SUFFIXES {
            if attempt > 0 {
                candidate = suffixed_name(desired_name, attempt);
            }
            match atomic_rename_noreplace(&self.root_dir, staged_rel, &candidate)? {
                RenameOutcome::Renamed => {
                    sync_dir(&self.root_path)?;
                    return Ok(candidate);
                }
                RenameOutcome::AlreadyExists => continue,
            }
        }
        bail!("exhausted {MAX_COLLISION_SUFFIXES} non-clobbering filename candidates for {desired_name:?}");
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum RenameOutcome {
    Renamed,
    AlreadyExists,
}

#[cfg(target_os = "linux")]
fn atomic_rename_noreplace(root: &Dir, src_rel: &str, dst_rel: &str) -> Result<RenameOutcome> {
    use rustix::fs::{RenameFlags, renameat_with};
    use rustix::io::Errno;

    match renameat_with(root, src_rel, root, dst_rel, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(RenameOutcome::Renamed),
        Err(Errno::EXIST) => Ok(RenameOutcome::AlreadyExists),
        Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {
            bail!("filesystem does not support atomic RENAME_NOREPLACE; refusing clobbering fallback")
        }
        Err(e) => Err(anyhow::anyhow!("renameat2(RENAME_NOREPLACE) failed: {e}")),
    }
}

#[cfg(not(target_os = "linux"))]
fn atomic_rename_noreplace(_root: &Dir, _src_rel: &str, _dst_rel: &str) -> Result<RenameOutcome> {
    // Windows (handle-based FileRenameInfoEx / MoveFileExW) and macOS (renameatx_np RENAME_EXCL)
    // require native-platform verification before acceptance in ADR-0006.
    bail!("platform atomic no-clobber rename not yet verified on this OS in Phase 0")
}

fn suffixed_name(desired: &str, idx: u32) -> String {
    match desired.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({idx}).{ext}"),
        _ => format!("{desired} ({idx})"),
    }
}
