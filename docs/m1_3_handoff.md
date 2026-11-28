# DropSite — M1.2 Closure Record & M1.3 Session Handoff

## M1.3 acceptance evidence

**Status** — Accepted and closed on November 28, 2026. The accepted `main`
baseline is `2390db5bc63612e1f39f6088bb7fd346074a4126`, with the same tree
as the tested branch tip `f412254cc69a104f0ebb4b6513ea56dfe284ea59`.
The independent review confirmed all four required jobs passed in
[CI run 46130293071](https://github.com/pixelhackstudios/drop-site/actions/runs/46130293071),
with 438 passing test executions across the three native platforms.

The finalization journal now records the file-flushed level before replacement.
Live completion incorporates the directory sync result after that sync returns.
Recovery distinguishes journal-less staging cleanup from journal-backed abandonment
and preserves commit uncertainty if cleanup was interrupted after journal deletion.

### Local verification

The November 28, 2026 verification ran on Ubuntu 26.04.1 x86-64, ext4, and
Rust 1.98.0. The workspace checks `make check`, `make test`, and `make lint`
each exited 0. The full workspace passed **147 tests** with zero failures or
ignored tests.

| Crate | Passed |
| --- | ---: |
| `dropsite-cli` | 5 |
| `dropsite-core` | 63 |
| `dropsite-identity` | 4 |
| `dropsite-protocol` | 15 |
| `dropsite-transfers` | 56 |
| `dropsite-transport` | 4 |

The regressions reproduced the Core misclassification and both journal
overstatements against `55369504128213e3d6740ee8b5a565dbfecb258f`, with a
fault hook added to stop after terminal journal replacement for the baseline.
The corrected code passed the interrupted-cleanup and independent file-sync
and directory-sync downgrade checks.

`python3 scripts/verify_m1_2_compat.py` exited 0 against the historical M1.2
binary built from `23cab5077c2925e40f0b2b711e9009084dad8b01`. Pairing, ping,
and a 143,360-byte single-file transfer with matching SHA-256 passed in both
directions.

Local command results are in `.harness/evidence.jsonl`. The full workspace test
log is in `target/m1_3_final_workspace_test.log`. The baseline regression patch
is in `target/m1_3_baseline_regressions.patch`.

### Native CI

All four required jobs passed on `6d818e36b7efad3243a10f89f28f81471b3b5669`,
including governance and Clippy with warnings denied on each native runner.
[DropSite CI run 46129908666](https://github.com/pixelhackstudios/drop-site/actions/runs/46129908666).

| Runner | Workspace tests passed | Failed | Ignored |
| --- | ---: | ---: | ---: |
| Ubuntu | 147 | 0 | 0 |
| Windows | 145 | 0 | 0 |
| macOS headless, excluding the multicast test | 146 | 0 | 0 |

The separate macOS mDNS diagnostic failed with `No route to host (os error 65)`
while sending multicast. The diagnostic is non-blocking under the existing
workflow. Ubuntu and Windows passed the mDNS test in their workspace runs.

### Release benchmarks

`python3 scripts/bench_m1_3.py` exited 0 using the release CLI at `6d818e3`.
These are same-host loopback measurements. Elapsed time runs from sender
startup through receiver completion and sender exit. Peak RSS is sampled
per process. Every completed case verified the folder tree SHA-256 and left
zero staging entries. The prior `slice3-fixes-bench` ledger result is retained.

| Workload | Elapsed (s) | MiB/s | Files/s | Sender peak RSS (MiB) | Receiver peak RSS (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Empty folder, 4 directories | 0.038 | — | — | 25.84 | 25.93 |
| Media, 512 MiB | 1.571 | 325.9 | 1.3 | 28.93 | 25.89 |
| 10,000 files of 1 KiB | 6.112 | 1.6 | 1636.1 | 25.92 | 26.49 |
| Mixed project, 131.91 MiB | 1.015 | 130.0 | 987.3 | 26.64 | 25.95 |
| Deep tree, 48 directory levels | 0.059 | 0.1 | 152.4 | 25.92 | 25.87 |
| 100,000 entries, 99,000 files | 61.458 | 0.1 | 1610.8 | 60.90 | 39.86 |
| 4 files, 64 MiB | 0.379 | 168.7 | 10.5 | 26.13 | 25.70 |
| 4 files, 512 MiB | 1.537 | 333.1 | 2.6 | 28.05 | 25.86 |
| 4 files, 2 GiB | 5.851 | 350.0 | 0.7 | 29.30 | 27.21 |

- Midstream cancellation at 13,893,632 bytes reached sender exit in 3.2 ms
  and the receiver's cancellation event in 2.2 ms. No final folder or staging
  entries remained.
- Two concurrent mixed folders reached 172.0 MiB/s aggregate with 29.50 MiB
  receiver peak RSS. A concurrent 256 MiB file and mixed folder reached
  317.5 MiB/s with 28.84 MiB receiver peak RSS. Both cases left zero staging
  entries.

Full measurements are in `target/m1_3_final_benchmark.log`.

### Remaining verification boundaries

- Two-machine LAN discovery and throughput, physical interface selection,
  VPN/overlay exclusion, and QUIC migration remain unverified.
- Fault injection verifies the recovery branches. Sudden power-loss tests on
  physical ext4, btrfs, APFS, and NTFS volumes remain unverified.
- Interactive macOS mDNS remains unverified. The headless CI multicast probe
  runs separately as a diagnostic.
- Native OS keyring integration and independent cryptographic and security
  review remain pre-release requirements.

### M1.4 prerequisites

Independent M1.3 acceptance is complete. The independent M1.4 review
approved the milestone scope in principle. Review the revised resume contract
and targeted measurements before seeking authorization for production
implementation. The contract includes batched durable chunk checkpoints and
partial `ChunkRanges` negotiation. Resume must revalidate uncheckpointed or suspect
ranges, detect source changes against the accepted manifest, and operate within
the shared resource budgets. See [PROTOCOL.md](../PROTOCOL.md) and
[INVARIANTS.md](../INVARIANTS.md).

The numbered sections below preserve the original M1.2 closure and M1.3
planning record.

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
- **Guardrails:** Follow the formatting and source-size guardrails in `AGENTS.md` (≤ 300 lines preferred, 301–500 advisory, > 500 requires explicit approval or decomposition), obey `MODULARITY.md` crate DAG, verify all platform-specific OS APIs before coding, avoid unnecessary dependencies (`deny.toml`), never log secrets/exporter material/SAS codes/sensitive paths, and do not commit or push without explicit authorization.
- **Host / Sandbox notes (`logos`, Ubuntu Linux, `rustc 1.98.0`):**
  - Default sandbox has loopback `lo` only (`make check`, `make lint`, and all non-mDNS tests run sandboxed).
  - `test_mdns_local_discovery_announces_and_connects` requires a multicast-capable NIC outside the sandbox (passes in ~0.75s on host `logos`, `ubuntu-latest`, and `windows-latest`).

### First Reading List for the New M1.3 Context Window
1. `AGENTS.md`, `MODULARITY.md`, `INVARIANTS.md`, `SECURITY.md`, `THREAT_MODEL.md`
2. `PROTOCOL.md` (especially §5 transfer protocol)
3. `docs/decisions/0004-wire-format-and-verified-streaming.md` and `docs/decisions/0006-filesystem-safety-durability-and-source-integrity.md`
4. `crates/dropsite-transfers/src/{lib.rs,path_guard.rs,source_pin.rs,confinement.rs,staging_lock.rs,durability.rs,recovery.rs,budget.rs}`
5. `crates/dropsite-core/src/{state.rs,transfer_state.rs,transfer_stream_recv.rs,transfer_stream_recv_fin.rs,transfer_stream_send.rs}`
