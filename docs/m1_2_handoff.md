# DropSite — M1.1 → M1.2 Session Handoff

## 1. Current Repository State

- **Workspace:** `/home/scott/Development/drop-site`
- **Branch / Commit:** `main` at `ed34602` (`origin/main`, clean working tree prior to this handoff doc)
- **M1.1 Disposition:** **APPROVED & CLOSED** (GitHub Actions run `45977846525` passed across `ubuntu-latest`, `windows-latest`, and `macos-latest`).
- **Verified Baseline Counts (commit `ed34602`):**
  - **Production workspace tests:** 25/25 passed (`dropsite-cli`: 2, `dropsite-core`: 12, `dropsite-identity`: 4, `dropsite-protocol`: 3, `dropsite-transport`: 4).
  - **Spike regression tests:** 10/10 passed (`spikes/fs-safety`: 4, `spikes/transport-streaming`: 6).
  - **Governance (`scripts/check_repo.py`):** 46 source files checked (all ≤ 300 lines, 0 warnings/errors), 1,101 transitive crates audited.
  - **Clippy:** `cargo clippy --workspace --all-targets -- -D warnings` + `spikes/` clean.

## 2. What Exists Today (M1.1 Production Crates)

- `crates/dropsite-identity` — Portable `UserId` + per-device `DeviceId`, signed `DeviceCertificate`, `EncryptedFileSecretStore` (Argon2id + AES-256-GCM / XChaCha20-Poly1305), `FileTrustStore` (atomic temp+sync+rename CBOR, device-specific trust), `SecretBytes` (`ZeroizeOnDrop` + redacted `Debug`).
- `crates/dropsite-protocol` — Versioned Core Deterministic CBOR (RFC 8949 §4.2) framing with pre-allocation size/depth/item bounds, `IdentityHello`/`IdentityProof` transcript & PoP, Vaudenay/ZRTP commit-then-reveal pairing frames (`PairCommit`, `PairChallenge`, `PairReveal`, `PairDecision`), unbiased 6-digit SAS rejection sampling, `ControlMessage` (`Ping`/`Pong`/`Error`).
- `crates/dropsite-transport` — `iroh 1.5.0` LAN-only seam (`RelayMode::Disabled`, `PortmapperConfig::Disabled`, zero `iroh::*` in public API), `ConnectionTicket` (`ds1:...`), `InterfacePolicy` (`LanOnly`/`LoopbackOnly`) enforced at socket bind (`bound_addrs()`), mDNS `AddrFilter`, outbound dial, and pre-handshake `accept()` refusal; `IrohSendStream::wait_acknowledged()`; fail-closed Linux `EgressMonitor` (`EgressObservation::Unsupported` on non-Linux).
- `crates/dropsite-core` — Zero-GUI authoritative runtime (`engine.rs`, `commands.rs`, `session.rs`, `control.rs`, `pairing.rs`, `rate_limit.rs`, `state.rs`, `wire.rs`) exposing the 4-part contract (`CoreCommand`, `CommandResult`, `CoreSnapshot`, `CoreEvent`). Overall pairing deadline, deterministic simultaneous-initiation tie-breaking (`should_yield_simultaneous_pairing`), mutual local+remote trust checks, guaranteed slot/prompt cleanup on timeout/error/trust-persistence failure.
- `apps/cli` — Headless CLI (`init`, `whoami`, `trust-list`, `trust-revoke`, `listen`, `pair`, `ping`) depending strictly on `dropsite-core` only. Explicitly rejects `--passphrase` argv (requires `--passphrase-stdin`, `DROPSITE_PASSPHRASE`, or `--ephemeral`).

## 3. Target Milestone: M1.2 — Secure Single-File Transfers

### Strict Scope Boundary
- **In scope for M1.2:**
  1. Finalize `PROTOCOL.md` §5 for single-file transfers (metadata-first `TransferOffer`, receiver consent `TransferAccept`/`TransferReject`, verified streaming frames, cancellation, completion).
  2. Introduce `crates/dropsite-transfers` per `MODULARITY.md` (permitted internal deps: `dropsite-identity`, `dropsite-protocol` **only**; zero transport crates, zero GUI crates, `#![forbid(unsafe_code)]` unless explicitly audited/justified in `SECURITY.md` for OS confinement primitives — check `spikes/fs-safety` for proven patterns!).
  3. Port & harden verified streaming (`bao-tree 0.17`, 16 KiB chunk groups, BLAKE3 Merkle verification) and filesystem confinement/durability from Phase 0 spikes (`spikes/transport-streaming`, `spikes/fs-safety`, `docs/decisions/0004` & `0006`):
     - Sender source integrity checks (open-once handle / TOCTOU & symlink-swap / mid-transfer mutation detection).
     - Receiver sandbox confinement (reject hostile wire paths, path traversal, symlinks, reserved Windows names, Unicode/case collisions).
     - Free-space / size-budget enforcement and explicit **per-transfer user consent** (authorization != consent, `INV-SEC-01`/`04`).
     - Atomic no-clobber finalization (`INV-FS-02`) into receiving directory; clean temp-file cleanup on reject/cancel/corrupt-chunk failure.
  4. Wire single-file transfer orchestration into `dropsite-core` (`CoreCommand`, `CoreSnapshot`, `CoreEvent` with coalesced progress + non-droppable security/consent/terminal events) and `apps/cli` (`send`, `listen` receiving offers with explicit consent or `--auto-accept` for tests).
  5. Measure real two-process transfer throughput, peak RSS, and hostile-peer/tampered-chunk/path-traversal/cancel regression tests.
- **Explicitly OUT of scope for M1.2 (do not scaffold):**
  - Folder/multi-file transfers (`M1.3`).
  - Interrupted transfer checkpoint resume (`M1.4` — design manifest/chunk layout compatibly with `bao-tree`, do not build resume UX/persistence prematurely unless scoped).
  - Native desktop GUI (`M1.5` — Iced + `tiny-skia` remains leading candidate, not finalized).
  - M2+ servers, relays, communities, or private messaging E2EE.

### Outstanding Obligations Carried Forward from M1.1 Review
1. **Must address during M1.2:**
   - Bound all **outbound** connection/handshake/stream setup operations with explicit deadlines (M1.1 bounded inbound `IdentityHandshake` and pairing exchanges, but outbound connect/handshake/stream open still need explicit deadlines).
   - Enforce transfer-session concurrency, memory (slab/buffer), and per-frame/per-file resource budgets (`INVARIANTS.md`).
2. **Ongoing measurement/verification:**
   - Physical network-interface selection, VPN/overlay exclusion, and QUIC connection migration.
   - Native interactive macOS mDNS (headless `macos-latest` CI hit `os error 65` / `EHOSTUNREACH` on `224.0.0.251:5353` under macOS 15 LNP; Linux & Windows CI verified mDNS) and physical two-machine LAN discovery.
3. **Outstanding before public distribution (tracked in `docs/decisions/0002`):**
   - Native OS keyring integration (Linux Secret Service, macOS Keychain, Windows Credential Manager).
   - Independent third-party cryptographic security review.

## 4. Working Rules & Environment Notes

- **Primary directive (`AGENTS.md`):** **`DON'T GUESS. MEASURE!`** Reproduce defects before fixing, record every verification claim with `python3 .harness/record_check.py --ledger .harness/evidence.jsonl --label <label> -- <cmd>`, and report unverified platforms/hardware honestly.
- **Guardrails:** Keep every `.rs` file ≤ 300 lines (301–500 requires justification; > 500 requires user approval); strictly obey `MODULARITY.md` DAG enforced by `scripts/check_repo.py`; `#![forbid(unsafe_code)]` where possible; commercial-compatible dependencies (`deny.toml`); never log secrets/exporter bytes/SAS codes/sensitive paths.
- **Host / Sandbox notes (`logos`, Ubuntu Linux, `rustc 1.98.0`):**
  - Standard sandbox has loopback `lo` only (no outbound internet, no multicast LAN NIC). `make check`, `make lint`, and all non-mDNS tests run sandboxed (`--offline` works for cached crates; adding new crates to `Cargo.toml` requires network outside sandbox).
  - `test_mdns_local_discovery_announces_and_connects` requires a multicast-capable NIC (passes in ~0.78s on host `logos`, `ubuntu-latest`, and `windows-latest`; fails in loopback-only sandbox).
- **Git discipline:** Do **not** commit or push without explicit user confirmation.

## 5. First Reading List for the New M1.2 Context Window

Read these before designing or writing any M1.2 code:
1. `AGENTS.md`, `MODULARITY.md`, `INVARIANTS.md`, `PROTOCOL.md` (§5)
2. `docs/decisions/0004-wire-format-and-verified-streaming.md`
3. `docs/decisions/0006-filesystem-safety-durability-and-source-integrity.md`
4. `docs/phase0_evidence_report.md`
5. `spikes/fs-safety/src/` and `spikes/transport-streaming/src/` (proven Phase 0 reference implementations)
