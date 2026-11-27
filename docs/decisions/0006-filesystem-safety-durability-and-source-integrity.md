# ADR-0006: Filesystem Confinement, Crash Durability & Sender Source Integrity

- **Status:** Proposed (Pending Phase 0 Spike C & Cross-Platform Verification)
- **Date:** 2026-11-27

## Context

File-transfer applications fail most severely at filesystem boundaries: path traversal, symlink/junction races, silent overwrites, power-loss journal corruption, and unintended transmission of mutated sender files. Four separate guarantees must not be conflated:
1. **No-clobber** (existing destinations cannot be overwritten)
2. **Atomic finalization** (other processes never see partially finalized transfers)
3. **Filesystem confinement** (writes cannot escape `<receive_root>`)
4. **Crash durability** (completed checkpoints and finalizations survive unexpected power loss)

## Decision (Proposed)

1. **Strict manifest & path rejection (`INV-FS-01`):** Reject relative-path violations, `\`, `.`/`..`, control/forbidden chars, trailing dots/spaces, drive/UNC/ADS prefixes, Windows reserved names bare or with extensions (`CON.txt`), case/Unicode NFC-NFD collisions, file/dir prefix collisions, and all symlinks/hardlinks/junctions/reparse points.
2. **Platform confinement & atomic no-clobber (`INV-FS-02`):**
   - **Linux:** Directory-FD confinement (`cap-std` / `O_NOFOLLOW`) + `renameat2(RENAME_NOREPLACE)` for files and directories.
   - **macOS (unverified on Linux host):** Directory-FD confinement + `renameatx_np(RENAME_EXCL)` + `F_FULLFSYNC` evaluation.
   - **Windows (unverified on Linux host):** Treat path-based `MoveFileExW` as no-clobber only (insufficient alone for race-resistant parent confinement); evaluate handle-based operations (`CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT`, `SetFileInformationByHandle` / `FileRenameInfoEx` / `cap-std` Windows implementation) and document exact guarantees.
   - Fail safely if an underlying filesystem does not support atomic no-clobber—never downgrade to clobbering `rename()`.
3. **Crash-consistent durability (`INV-FS-03`, `INV-FS-04`):**
   - Batched checkpoint ordering: verify payload → write staging → `sync_data` payload → write & `sync_all` temp journal → atomic replace journal → **sync containing directory metadata** where required by the OS.
   - Post-finalization crash recovery: detect already-finalized transfers safely without duplicating, overwriting, or discarding completed content.
4. **Sender source integrity (`INV-FS-05`):**
   - Open source files with handle-level `O_NOFOLLOW`/reparse protection and verify content consistency against the accepted manifest during streaming and resume; abort with a clear error on mutation without requiring default full-file duplication.

## Measured Evidence (Phase 0 Spike C — `spike-fs-safety` on Linux x86_64)

All four automated test suites passed (`exit 0`, 109 transitive crates, 0 license violations, 0 clippy warnings):

1. **Hostile Wire Paths & Manifest Collisions (`test_hostile_wire_paths_and_collisions_rejected`):** Verified strict rejection of `..`, `.`, `/etc/passwd`, `a\b`, NUL/newlines, `file:ads`, `C:/...`, trailing `.`/` `, bare and extended Windows reserved names (`CON`, `con.txt`, `sub/NUL.tar.gz`, `COM1.log`, `LPT9`), case collisions, Unicode NFC/NFD collisions (`café`), and file/directory prefix collisions (`docs/item` vs `docs/item/child.txt`).
2. **Confinement & Concurrent Atomic No-Clobber (`test_symlink_confinement_and_concurrent_atomic_no_clobber`):**
   - Verified `cap-std 4.0.3` blocked writing through a planted symlink inside `.dropsite-staging/` escaping `<receive_root>`.
   - Verified Linux `rustix::fs::renameat_with(..., RenameFlags::NOREPLACE)` across **16 concurrent threads** racing to finalize `report.txt` produced 16 unique files with zero overwrites, AND verified atomic no-clobber works for directories (`photos` -> `photos (1)`).
   - Explicitly fails safely on `ENOSYS`/`EINVAL`/`OPNOTSUPP` (no fallback to clobbering `rename()`).
3. **Crash Checkpoints, Directory Metadata Sync & Post-Finalization Recovery (`test_crash_checkpoint_revalidation_and_post_finalization_recovery`):**
   - Verified 7-step ordering (verify → write → `sync_data` → temp journal `sync_all` → atomic rename → `sync_dir` parent directory).
   - Simulated mid-write crash truncation/corruption after chunk 1: recovery detected exact missing/corrupt chunks `[2, 3]`.
   - Simulated crash *after* atomic finalization moved `archive.bin` and *before* `Completed` journal write: `recover_post_finalization_crash` verified the finalized file by BLAKE3 hash and transitioned cleanly to `Completed` without duplicating or discarding.
4. **Sender Source Integrity (`test_sender_source_integrity_detects_mutation_and_symlink_swap`):**
   - Verified `O_NOFOLLOW` open rejects symlink sources, and both in-place content mutation and symlink substitution mid-transfer are detected and aborted cleanly without full-file duplication.

### Cross-Platform Verification Coverage (Accurate as of CI `ef1c31c`)
- **Linux (`ubuntu-latest` + `logos`):** All 4 suites (wire path/collisions, `cap-std` confinement + 16-thread `renameat2(RENAME_NOREPLACE)`, 7-step crash checkpoints + `sync_dir` + post-finalization recovery, sender `O_NOFOLLOW` + mutation/symlink swap) **verified**.
- **macOS (`macos-latest` CI):** Wire path/collisions + sender `O_NOFOLLOW` mutation/symlink swap (`#[cfg(unix)]`) **verified**. Atomic no-clobber (`renameatx_np(RENAME_EXCL)`) and `F_FULLFSYNC` durability are **unimplemented and unverified** (Linux-gated tests excluded on macOS).
- **Windows (`windows-latest` CI):** Wire path/collisions **verified**. Sender source integrity, handle-based confinement (`CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)` + `SetFileInformationByHandle(FileRenameInfoEx)`), and crash durability are **unimplemented and unverified** (excluded on Windows). Remains `Proposed` until M1.2–M1.4 platform verification completes.
