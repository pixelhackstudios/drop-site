# DropSite — M1.2 Closure Record & M1.3 Session Handoff

## 1. M1.2 Closure Record & Current Repository State

- **Workspace:** `/home/scott/Development/drop-site`
- **Branch / Closure Commit:** `main` at `23cab5077c2925e40f0b2b711e9009084dad8b01` (`origin/main`), followed by the non-blocking post-closure maintenance update (`scripts/bench_m1_2.py` `.staging.lock` exclusion and this handoff document).
- **M1.2 Disposition:** **ACCEPTED & FORMALLY CLOSED**
  - Independent remote review completed against `23cab507`.
  - **GitHub Actions Run `46079189284`:** All four production jobs passed in **3m 26s** (down **76.1%** from the original 14m 23s workflow):
    - Governance & Architecture: Passed
    - Linux production (tests + Clippy): Passed
    - Windows production (tests + Clippy): Passed
    - macOS production (tests + Clippy): Passed
  - **All M1.2 P1 findings (`P1-01` through `P1-17`)** accepted within the reviewed M1.2 engineering scope.
- **Verified Production Baseline (commit `23cab507`):**
  - **Production test suite:** **79/79 passed** (`dropsite-core`: 41, `dropsite-transfers`: 19, `dropsite-protocol`: 7, `dropsite-transport`: 4, `dropsite-identity`: 4, `dropsite-cli`: 4).
  - **Governance (`scripts/check_repo.py`):** 90 governed source files (all ≤ 300 lines, 0 warnings, 0 errors), 827 audited transitive crates.
  - **Clippy:** `cargo clippy --workspace --all-targets -- -D warnings` clean across Linux, Windows, and macOS.
- **Phase 0 Retirement Completed (`0417615`, `23cab507`):**
  - `spikes/transport-streaming`, `spikes/fs-safety`, and `run_phase0_checks.sh` retired (archived in Git history through `1c31b2d` / `0417615`).
  - Historical research, benchmarks, and ADRs remain preserved in `docs/phase0_evidence_report.md` and `docs/decisions/`.
  - `spikes/desktop-iced` retained as an isolated reference until M1.5 (excluded from default `make lint` / `make test`; verified via `make check-spikes` / `make lint-spikes` and `.github/workflows/spikes.yml`).

## 2. Production Architecture Ready for M1.3 Reuse

Build M1.3 folder transfers directly on these existing production crates and primitives rather than duplicating transfer, staging, budgeting, or durability machinery:

- **`crates/dropsite-identity`**: Portable `UserId`, per-device `DeviceId`, signed `DeviceCertificate`, `EncryptedFileSecretStore`, atomic `FileTrustStore`, `SecretBytes` (`ZeroizeOnDrop` + redacted `Debug`).
- **`crates/dropsite-protocol`**: Versioned Core Deterministic CBOR (RFC 8949 §4.2) with pre-allocation bounds; identity handshake & PoP; Vaudenay/ZRTP pairing; M1.2 single-file transfer messages (`TransferOffer`, `Accept`, `Reject`, `PrepareProgress`, `Ready`, `Start`, `Cancel`, `Complete`, `Error`, `CompletionDurability`), `transfer_offer_commitment`, `SenderTransferFsm`, and `ReceiverTransferFsm`.
- **`crates/dropsite-transport`**: `iroh 1.5` LAN-only seam (`RelayMode::Disabled`, `PortmapperConfig::Disabled`), `ConnectionTicket`, `InterfacePolicy`, `IrohSendStream::wait_acknowledged()`, Linux `EgressMonitor`.
- **`crates/dropsite-transfers`** (transport-independent; permitted internal deps: `dropsite-identity`, `dropsite-protocol` only):
  - `path_guard.rs`: `ValidatedFileName`, `sanitize_terminal_text` (rejects traversal, control chars, Unicode spoofing/bidi, Windows reserved names, `.dropsite-*` staging namespace).
  - `source_pin.rs`: `PinnedSourceFile` (open-once handle pinning, rejects symlinks/reparse points/FIFOs/special files, detects replacement & mid-transfer mutation).
  - `budget.rs` & `budget_permits.rs`: `ResourceBudgetManager` with RAII permits for connections, pre-offer streams, pending offers, active transfers, buffer pool, atomic free-space-checked staging/outboard reservations, hash workers, and open files.
  - `bao_stream.rs` & `bao_slab.rs`: `DiskBackedOutboard` (`bao-tree 0.17`, 16 KiB chunk groups), `stream_send_verified`, `stream_recv_verified`, and `BlockingIoTracker` + worker-owned permit bundles (carry this blocking-worker ownership pattern forward into all new async/blocking subsystems).
  - `confinement.rs`, `staging_lock.rs`, `durability.rs`, `recovery.rs`, `platform/{linux,macos,windows}.rs`:
    - `ConfinedReceiveRoot` pinned `cap_std::fs::Dir` confinement.
    - Two-level staging ownership: persistent `.dropsite-staging/.staging.lock` root coordination lock (held transiently during init, recovery claiming, and cleanup) + per-transfer `<staging_key>/staging.lock` liveness lock (`StagedCleanupHandle` keeps directory handle, lock file, and its `OpenFilePermit` bound together).
    - Pre-commit vs post-commit finalization boundary (`FinalizeOutcome`, `TransferError::PostCommitFailure`), platform-honest `DurabilityLevel` (`FullDirectoryAndFileSync` vs `FileFlushedDirectorySyncUnavailable`), and isolated per-record startup crash recovery (`recover_all_finalizing`, `verify_recovery_evidence`).
- **`crates/dropsite-core`**: Zero-GUI authoritative runtime (`CoreCommand`, `CommandResult`, `CoreSnapshot`, `CoreEvent`), `TransferRegistry` (`WireTransferKey` session isolation, serialized `check_active_and_trusted` activation boundary), receiver/sender streaming & finalization orchestration, and authoritative diagnostics (`startup_recovery_outcomes`, `startup_recovery_errors`, bounded `staging_cleanup_errors`).
- **`apps/cli`**: Headless CLI (`init`, `whoami`, `trust-list`, `trust-revoke`, `listen`, `pair`, `ping`, `send`) driving `dropsite-core` exclusively.

## 3. Next Milestone: M1.3 — Folder Transfers

**Status: Awaiting planning instructions — do NOT begin M1.3 implementation until scope and design are agreed.**

### Key M1.3 Planning Topics to Align On First
1. **Protocol & Compatibility (`PROTOCOL.md`)**: Capability advertisement and wire framing for folder/multi-file offers, manifest commitment & verification, per-entry vs aggregate streaming, cancellation, and preserving clean M1.2 single-file interoperability.
2. **Filesystem & Path Confinement**: Multi-segment relative path validation (extending `path_guard.rs`), cross-platform case/Unicode collision detection across sibling entries within a folder tree, symlink/hardlink/special-file handling during folder scanning (fail-closed / reject vs skip), and empty directory handling.
3. **Consent & Resource Budgeting**: Metadata-first consent summary (root folder name, file/dir counts, total bytes, largest/entry bounds) before any disk allocation; aggregate free-space reservation, bounded entry counts, bounded manifest size, and bounded concurrent open-file/buffer permits across multi-file trees.
4. **Staging, Atomic Publication & Crash Recovery**: Extending the M1.2 staging/finalization/recovery model to folder trees (no-clobber root directory collision resolution, pre-commit vs post-commit atomicity boundaries, honest durability reporting, and startup recovery).
5. **Core & CLI Surface**: `CoreCommand`, `CoreSnapshot` progress/entry projections, `CoreEvent`, and `apps/cli` folder send/receive ergonomics.

### Explicitly Out of Scope for M1.3 (Do Not Scaffold)
- Interrupted transfer checkpoint resume (`M1.4` — keep manifest/chunk structure compatible with future resume without building resume UX/state prematurely).
- Native desktop GUI (`M1.5` — `spikes/desktop-iced` stays isolated until M1.5).
- M2+ servers, relays, communities, or private messaging E2EE.

## 4. Carried-Forward Follow-Ups & Verification Boundaries

### Follow-Up Engineering Note (Address During M1.3/M1.4 Staging Expansion)
- In `crates/dropsite-transfers/src/confinement.rs` (`create_staged_transfer_with_hook` rollback path, line ~202), a secondary cleanup failure during failed staging initialization is currently discarded with `let _ = cleanup_transfer_staging_locked(...)`. Surface or chain that secondary diagnostic when extending staging/recovery for M1.3/M1.4.

### Remaining Unverified / Pre-Release Boundaries (Report Honestly — Never Overclaim)
- **Physical LAN & network conditions:** Two-machine physical LAN throughput/discovery, real-world NIC selection, VPN/overlay exclusion, and QUIC connection migration remain unverified.
- **Hardware power-loss durability:** Real sudden-power-cut tests on physical ext4/btrfs/APFS/NTFS volumes remain unverified; durability guarantees are currently verified via syscall contracts and fault injection.
- **Native interactive macOS mDNS:** Headless `macos-latest` CI cannot complete raw mDNS multicast (`224.0.0.251:5353`) under macOS 15 Local Network Privacy; Linux and Windows native CI verify mDNS.
- **Pre-release security milestones (tracked in `docs/decisions/0002`):**
  - Independent third-party cryptographic and security audit.
  - Native OS keyring integration (Linux Secret Service, macOS Keychain, Windows Credential Manager).

## 5. Working Rules, Environment & First Reading List

- **Primary directive (`AGENTS.md`):** **`DON'T GUESS. MEASURE!`** Reproduce defects before fixing, record every check via `python3 .harness/record_check.py --ledger .harness/evidence.jsonl --label <label> -- <cmd>`, and keep local vs CI vs unverified claims explicit.
- **Guardrails:** Keep every `.rs` and `.py` file ≤ 300 lines (`scripts/check_repo.py`), obey `MODULARITY.md` crate DAG, verify all platform-specific OS APIs before coding, avoid unnecessary dependencies (`deny.toml`), never log secrets/exporter material/SAS codes/sensitive paths, and do not commit or push without explicit authorization.
- **Host / Sandbox notes (`logos`, Ubuntu Linux, `rustc 1.98.0`):**
  - Default sandbox has loopback `lo` only (`make check`, `make lint`, and all non-mDNS tests run sandboxed).
  - `test_mdns_local_discovery_announces_and_connects` requires a multicast-capable NIC outside the sandbox (passes in ~0.75s on host `logos`, `ubuntu-latest`, and `windows-latest`).

### First Reading List for the New M1.3 Context Window
1. `AGENTS.md`, `MODULARITY.md`, `INVARIANTS.md`, `SECURITY.md`, `THREAT_MODEL.md`
2. `PROTOCOL.md` (especially §5 transfer protocol)
3. `docs/decisions/0004-wire-format-and-verified-streaming.md` and `docs/decisions/0006-filesystem-safety-durability-and-source-integrity.md`
4. `crates/dropsite-transfers/src/{lib.rs,path_guard.rs,source_pin.rs,confinement.rs,staging_lock.rs,durability.rs,recovery.rs,budget.rs}`
5. `crates/dropsite-core/src/{state.rs,transfer_state.rs,transfer_stream_recv.rs,transfer_stream_recv_fin.rs,transfer_stream_send.rs}`
