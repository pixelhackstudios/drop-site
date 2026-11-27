# DropSite — Phase 0 Evidence & Review Gate Report

**Date:** 2026-11-27  
**Disposition:** Phase 0 governance, automated enforcement, and isolated spikes complete on Linux x86_64. **Phase 1 production implementation has NOT started** (awaiting joint review and authorization).

---

## 1. Measurement Environment

| Property | Recorded Value |
| :--- | :--- |
| **OS / Kernel** | Ubuntu Linux, `7.0.0-44-generic #44-Ubuntu SMP PREEMPT_DYNAMIC x86_64` |
| **CPU** | Intel Core i7-10700K @ 3.80 GHz (8 cores / 16 threads) |
| **RAM** | 30 GiB |
| **Toolchain** | `rustc 1.98.0 (88d9e12ae 2026-08-18)`, `cargo 1.98.0`, `Python 3.14.4` |
| **Build Profiles** | `dev` (unit/integration tests & clippy); `--release` (256 MiB benchmarks & binary sizes) |
| **Key Locked Versions (`spikes/Cargo.lock`)** | `iroh 1.5.0`, `iroh-mdns-address-lookup 0.6.1`, `iroh-blobs 0.103.1`, `bao-tree 0.17.0` (+ `0.16.1` via `iroh-blobs`), `iced 0.14.0`, `rfd 0.17.2`, `cap-std 4.0.3`, `rustix 1.1.6`, `ciborium 0.2.2`, `ed25519-dalek 2.2.0` (+ `3.0.0` via `iroh`), `blake3 1.8.8` |
| **Network Conditions** | Agent sandbox (zero internet egress; loopback/local QUIC). Host-network `tcpdump` and Windows/macOS physical hardware tests are explicitly tracked as unverified below. |

---

## 2. Governance & Automated Enforcement Delivered

- **Authoritative Docs:** `AGENTS.md`, `MODULARITY.md`, `INVARIANTS.md`, `SECURITY.md`, `THREAT_MODEL.md`, `PROTOCOL.md`, `deny.toml`, `Makefile`, `.github/workflows/ci.yml`.
- **ADRs (`docs/decisions/`):** `ADR-0001` (`Accepted`), `ADR-0002` through `ADR-0006` (`Proposed`, updated with Phase 0 evidence).
- **Automated Repo Checker (`scripts/check_repo.py`):** Verifies required governance docs, Phase 0 isolation (`crates/` and `apps/` empty) / Phase 1+ permitted DAG + GUI-leak prevention, source-size guardrails (≤ 300 lines; every Phase 0 file is ≤ 300 lines), and full transitive SPDX commercial license auditing across all **695** locked crates (**0 errors, 0 warnings**).
- **Evidence Recorder:** `.harness/record_check.py` installed and used to record all runs in `.harness/evidence.jsonl`.

---

## 3. Spike A — Transport, LAN Independence & Verified Streaming (`spikes/transport-streaming`)

### 3.1 Critical Iroh 1.5.0 Findings
- **Hidden Default Caught (`PortmapperConfig`):** Inspecting `iroh-1.5.0/src/endpoint.rs` and `portmapper.rs` showed that both `Builder::empty()` and `presets::Minimal` leave `PortmapperConfig::Enabled {}` active by default (sending UPnP/SSDP multicast probes that can trigger firewall dialogs). Production LAN mode **must** explicitly pass `.portmapper_config(PortmapperConfig::Disabled)` alongside `presets::Minimal` and `.relay_mode(RelayMode::Disabled)`.
- **TLS Exporter Identity Binding Verified:** `Connection::export_keying_material` matched identically across both peers; `test_iroh_lan_offline_handshake_egress_and_stolen_cert_rejection` passed:
  - Legitimate `DeviceCertificate` + `DeviceId` proof-of-possession succeeded with matching SAS.
  - Attacker presenting a victim's valid `DeviceCertificate` without the victim's `DeviceId` private key failed verification immediately.
  - `/proc/self/net/{tcp,tcp6,udp,udp6}` showed `unauthorized_external_remotes: []`.
- **SAS Cryptographic Review Finding:** Literature review (Pasini & Vaudenay 2006; ZRTP RFC 6189) confirms a **commit-then-reveal** step is required before opening nonces/parameters so an active MITM is bounded to a single blind guess (`1 / 10^6` for 6 digits), combined with global + per-peer attempt limits and zero 0-RTT auth (`INV-NET-04`). Updated `PROTOCOL.md` §4 and kept `ADR-0002` `Proposed`.

### 3.2 End-to-End 256 MiB Streaming Benchmarks (`--release`, Isolated Processes)

| Approach | Prep | TTFB | E2E | Throughput | Read Amp | Write Amp | 50% Resume | Peak RSS (`VmHWM`) | CPU Time |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`bao-tree 0.17.0`** (outboard + raw Iroh QUIC) | 89 ms | 90 ms | 1,063 ms | 240.83 MiB/s | 2.0x | **1.0x** | **475 ms** | **21.4 MiB** | 3,970 ms* |
| **`custom-blake3-1MiB`** (single-pass + raw Iroh QUIC) | 0 ms | 3 ms | 487 ms | 525.67 MiB/s | **1.0x** | **1.0x** | N/A | **26.8 MiB** | 1,510 ms |
| **`iroh-blobs 0.103.1`** (`FsStore` + `TryReference` + `export`) | 108 ms | 110 ms | 649 ms | 394.45 MiB/s | 2.0x | 2.0x | Store bitfield | **28.2 MiB** | 2,040 ms |

*\*Includes both the full 256 MiB pass and the 50% (128 MiB) resume pass. Unbuffered per-16-KiB `tokio::fs` syscalls explain why `bao-tree` trailed raw QUIC throughput; slab-buffered I/O in M1.2 will close that gap.*

### 3.3 Evidence-Based Recommendation (Spike A)
- **Adopt `iroh 1.5.0`** behind `dropsite-transport` (`presets::Minimal` + `RelayMode::Disabled` + `PortmapperConfig::Disabled` + `iroh-mdns-address-lookup 0.6.1`).
- **Reject `iroh-blobs 0.103.1`**: Its own README explicitly warns *"not yet considered production quality"*; `FsStore` spawns its own Tokio runtime + `redb` store, documents potential loss of recent writes on shutdown (violating `INV-FS-03`), adds 2.0x receiver write amp on export, and duplicates `bao-tree 0.16.1`.
- **Adopt `bao-tree 0.17.0` directly over DropSite's own framed Iroh QUIC streams**: Bounded 21.4 MiB RSS for 256 MiB files, verified 50% range resume, 1.0x receiver write amp, and full control over consent, confinement, and durable checkpoints. For 100 GB+ folders, display the offer immediately from metadata (<10 ms) and pipeline per-file outboard hashing on acceptance.

---

## 4. Spike C — Filesystem Safety, Durability & Source Integrity (`spikes/fs-safety`)

All 4 automated suites passed (`exit 0`; 109 transitive crates; 0 license warnings):
- **Wire Path & Collision Defense (`INV-FS-01`):** Rejected traversal, `\`, NUL/control chars, `C:`, ADS `:`, trailing `.`/` `, bare + extended Windows reserved names (`CON`, `con.txt`, `NUL.tar.gz`, `COM1.log`), case collisions, Unicode NFC/NFD collisions, and file/dir prefix collisions.
- **Confinement & Concurrent No-Clobber (`INV-FS-02`):** `cap-std 4.0.3` blocked escaping symlink writes; Linux `renameat2(RENAME_NOREPLACE)` succeeded across 16 concurrent threads finalizing `report.txt` (16 unique files, zero clobbers) and for directories (`photos` -> `photos (1)`).
- **Crash Durability & Post-Finalization Recovery (`INV-FS-03`, `INV-FS-04`):** Verified 7-step ordering (including parent `sync_dir`), crash-truncation revalidation identifying exact missing chunks `[2, 3]`, and post-finalization crash recovery recognizing completed content without duplicating or discarding.
- **Sender Source Integrity (`INV-FS-05`):** Verified `O_NOFOLLOW` open and mid-transfer detection of both in-place file mutation and symlink substitution without full-file duplication.

---

## 5. Spike B — Desktop UI Candidate (`spikes/desktop-iced`, Static Audit Only)

> [!IMPORTANT]
> **No GUI window was launched by the agent**, in strict compliance with Phase 0 rules.

- **Verified Statically:**
  - Compiles cleanly (`--release` unstripped binary: **24 MiB**; `clippy -D warnings`: 0 warnings).
  - Transitive dependency audit: **396 crates**, 100% commercially compatible licenses.
  - Confirms clean Elm-style wiring to `CoreCommand` / `CommandResult` / `CoreSnapshot` / `CoreEvent` (with lag-triggered snapshot resync), `rfd 0.17.2`, `window::Event::FileDropped`, custom dark theme, `text_editor`, and reactive rendering enabled by default (`unconditional-rendering` off).
- **Important Gap Found — Accessibility:** Source audit of `iced 0.14.0` and `iced_winit 0.14.1` confirmed **no `AccessKit` screen-reader integration** (`accesskit=False`). Keyboard focus works, but assistive-technology support is absent in upstream `iced 0.14.0` (a key comparison point against Slint).

---

## 6. Unverified Items & Recommended User Checks Before Phase 1

To maintain strict honesty, the following could **not** be verified inside this Linux headless sandbox:

1. **Interactive Iced Evaluation (User Launch Required):** Run on your desktop to measure idle CPU/RAM/GPU, frame pacing under transfer load, text selection/clipboard/IME feel, and HiDPI/fractional scaling:
   ```bash
   ./spikes/target/release/spike-desktop-iced
   ```
2. **Internet-Available Monitored Egress Check (Host Network):** Run Spike A on a host with active internet while capturing outbound non-LAN packets to confirm zero DNS/STUN/relay/UPnP egress:
   ```bash
   sudo tcpdump -i any -n 'not (net 127.0.0.0/8 or net 10.0.0.0/8 or net 172.16.0.0/12 or net 192.168.0.0/16 or net fe80::/10 or net fc00::/7 or host 224.0.0.251 or host ff02::fb)' &
   ./spikes/target/release/spike-transport-streaming 64 bao
   ```
3. **Windows & macOS Hardware Validation:** Native Windows handle-based confinement (`CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)` + `SetFileInformationByHandle(FileRenameInfoEx)`), Windows Defender Firewall, macOS `renameatx_np(RENAME_EXCL)`, `F_FULLFSYNC`, macOS 15+ Local Network Privacy prompts, and OS secret storage (`keyring`/`oo7`) are unverified until run on Windows/macOS CI or physical hardware.
4. **Formal SAS Pairing Spec Review:** Review the commit-then-reveal pairing protocol in `PROTOCOL.md` §4 before freezing wire framing in M1.1.
