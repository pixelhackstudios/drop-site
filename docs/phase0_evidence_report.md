# DropSite — Phase 0 Evidence & Review Gate Report (Final)

**Date:** 2026-11-27  
**Disposition:** Phase 0 governance, automated enforcement, native measurements, and cross-platform CI fixes are complete. **Phase 1 (M1.1) production implementation is ready for authorization** per [m1_1_scope.md](m1_1_scope.md); no production crates or file-transfer features have been implemented yet.

---

## 1. Measurement Environment

| Property | Recorded Value |
| :--- | :--- |
| **Host OS / Kernel** | Ubuntu Linux (`logos`), `7.0.0-44-generic #44-Ubuntu SMP PREEMPT_DYNAMIC x86_64`, Wayland |
| **CPU / RAM / GPUs** | Intel Core i7-10700K (8C/16T @ 3.80 GHz), 30 GiB RAM, NVIDIA GeForce RTX 3080 (driver 595.99.02) + Intel UHD 630 (Mesa 26.0.8) |
| **Toolchain** | `rustc 1.98.0 (88d9e12ae 2026-08-18)`, `cargo 1.98.0`, `Python 3.14.4` |
| **Build Profiles** | `dev` (automated tests & `clippy -D warnings`); `--release` (256 MiB benchmarks & Iced idle resource audit) |
| **Locked Spike Versions (`spikes/Cargo.lock`)** | `iroh 1.5.0`, `iroh-mdns-address-lookup 0.6.1`, `iroh-blobs 0.103.1`, `bao-tree 0.17.0` (+ `0.16.1`), `iced 0.14.0`, `rfd 0.17.2`, `cap-std 4.0.3`, `rustix 1.1.6`, `ciborium 0.2.2`, `ed25519-dalek 2.2.0` (+ `3.0.0`), `blake3 1.8.8` |
| **GitHub Actions CI (Commit `ef1c31c`)** | Run `45962232688`: **4/4 jobs passed** (`Governance & Architecture Checks`, `ubuntu-latest`, `macos-latest`, `windows-latest`) |

---

## 2. Spike A — Transport, Egress Verification & 256 MiB Benchmarks

### 2.1 Iroh 1.5.0 & Egress Observability Findings
- **Hidden Default Caught (`PortmapperConfig`):** Both `Builder::empty()` and `presets::Minimal` default to `PortmapperConfig::Enabled {}` (UPnP/SSDP multicast probing). Production LAN mode must explicitly pass `presets::Minimal` + `.relay_mode(RelayMode::Disabled)` + `.portmapper_config(PortmapperConfig::Disabled)`.
- **TLS Exporter Proof-of-Possession Verified:** `Connection::export_keying_material` matched identically across peers; stolen `DeviceCertificate` without matching `DeviceId` private key failed verification immediately.
- **Process-Attributed Egress Verification (`spikes/transport-streaming/src/egress.rs`):**
  - Replaced point-in-time namespace scan with `EgressMonitor` (periodic 20 ms sampling of `/proc/self/fd` socket inodes intersected with `/proc/self/net/{tcp,tcp6,udp,udp6}`) returning an explicit `EgressObservation` enum.
  - On live internet-connected host `logos`, all Spike A runs reported `external_remotes: []` (verified against a sibling-process isolation regression test).
  - **Explicit Observability Boundaries (Honest Reporting):**
    1. Linux procfs socket snapshots catch open TCP and connected-UDP sockets across lifecycle samples, but **cannot** guarantee catching transient unconnected single-shot UDP datagrams sent between ticks (comprehensive packet attribution requires eBPF, per-process firewall/cgroup tagging, or isolated network namespaces—note `unshare -r -n` returned `Function not implemented` inside the sandbox).
    2. On **macOS and Windows**, `EgressMonitor` now explicitly returns `EgressObservation::Unsupported { platform, reason }` (`is_verified_clean() == false`) instead of silently returning an empty list.
- **SAS Cryptographic Pairing Spec Finalized for M1.1 Review:** Updated `PROTOCOL.md` §4 with a Vaudenay / ZRTP (RFC 6189) commit-then-reveal exchange (`PairCommit` → `PairChallenge` → `PairReveal` → unbiased 6-digit SAS via rejection sampling → `PairDecision` MAC), global + per-peer limits, 0-RTT prohibition, and asymmetric commit recovery. *(No external third-party crypto audit has been performed yet.)*

### 2.2 Native 256 MiB Streaming Benchmarks on `logos` (`--release`, Isolated Processes)

| Approach | Prep | TTFB | E2E | Throughput | Read Amp | Write Amp | 50% Resume | Peak RSS (`VmHWM`) | CPU Time |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`bao-tree 0.17.0`** (outboard + raw Iroh QUIC) | 80 ms | 81 ms | 1,016 ms* | 251.97 MiB/s | 2.0x | **1.0x** | **479 ms** | **22.0 MiB** | 3,940 ms** |
| **`custom-blake3-1MiB`** (single-pass + raw Iroh QUIC) | 0 ms | 3 ms | 501 ms | 510.98 MiB/s | **1.0x** | **1.0x** | N/A | **27.2 MiB** | 1,550 ms |
| **`iroh-blobs 0.103.1`** (`FsStore` + `TryReference` + `export`) | 106 ms | 108 ms | 652 ms | 392.64 MiB/s | 2.0x | 2.0x | Store bitfield | **28.6 MiB** | 2,010 ms |

*\*Local loopback QUIC (not physical LAN); unbuffered 16 KiB `tokio::fs` syscalls explain `bao-tree` vs raw QUIC gap. \*\*Includes both full pass and 50% resume pass.*

**Decision Evidence:** Adopt **`iroh 1.5.0`** behind `dropsite-transport` and **`bao-tree 0.17.0`** (slab-buffered in M1.2, metadata-first offers for instant UX). Reject **`iroh-blobs 0.103.1`** (non-production README warning, separate Tokio runtime + `redb` store with documented shutdown write-loss risk violating `INV-FS-03`, 2.0x write amp, duplicate `bao-tree 0.16.1`).

---

## 3. Spike B — Iced 0.14.0 Idle CPU, RAM & GPU Investigation (`logos`, Wayland)

Direct 10-second steady-state idle measurement (`t=5s..15s` after launch, zero input) via `/proc/<pid>/stat`, `/proc/<pid>/status`, `/proc/<pid>/smaps_rollup`, `/proc/<pid>/smaps`, and `nvidia-smi` on `spikes/target/release/spike-desktop-iced` (unstripped binary: **24 MiB**, **396** transitive crates, 100% commercially compatible licenses):

| Configuration | Idle CPU (10s delta) | `VmRSS` | `Pss` | `Private_Dirty` | NVIDIA VRAM | Observation |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`wgpu` default** (RTX 3080 Vulkan, `MSAAx4`) | **0.50%** | **212.3 MiB** | **91.0 MiB** | **53.7 MiB** | **27 MiB** | Reactive rendering keeps idle CPU ~0.5%. `/proc/smaps` proves **~155 MiB of RSS is shared Vulkan/LLVM/NVIDIA driver mappings** (`libLLVM.so.21.1`: 40.8 MiB, `/dev/nvidiactl`: 28.7 MiB, `libnvidia-gpucomp`: 23.9 MiB, `libnvidia-glcore`: 13.0 MiB, `libnvidia-eglcore`: 9.7 MiB, `libnvidia-rtcore`: 8.6 MiB); actual Rust `[heap]` is only **15.1 MiB**. |
| **`wgpu` + `WGPU_POWER_PREF=low`** (Intel UHD 630) | — | — | — | — | — | **Crashed on hybrid-GPU Wayland** (`failed to import supplied dmabufs: Could not bind the given EGLImage to a CoglTexture2D` → `ERROR_SURFACE_LOST_KHR` → `wgpu` panic). Do not blindly force `LowPower` on Linux Wayland. |
| **`ICED_BACKEND=tiny-skia`** (CPU software renderer) | **0.40%** | **26.1 MiB** | **18.2 MiB** | **5.3 MiB** | **0 MiB** | **8.1x lower RSS, 10x lower private dirty RAM, 0 MiB VRAM, zero GPU driver wakeup/crash risk.** Rust `[heap]` is only **2.8 MiB** (`softbuffer` framebuffer: 6.0 MiB, binary: 10.0 MiB). |

**Open Framework Concern Retained (`ADR-0005`):** Upstream `iced 0.14.0` / `iced_winit 0.14.1` still lack **`AccessKit` screen-reader integration** (`accesskit=False`). Keep Iced vs. Slint evaluation open for M1.5 (and note `tiny-skia` as a compelling lightweight renderer option if Iced is selected).

---

## 4. Accurate Cross-Platform Verification Coverage Matrix

Green GitHub Actions CI (`ef1c31c`) proves compilation, linting, and platform-enabled tests pass—it does **not** prove unimplemented platform-specific primitives. Exact coverage:

| Capability / Test Suite | Linux (`ubuntu-latest` + `logos`) | macOS (`macos-latest` CI) | Windows (`windows-latest` CI) |
| :--- | :--- | :--- | :--- |
| Governance, DAG, line limits, 695-crate license audit | **Verified** | *(runs in governance job)* | *(runs in governance job)* |
| `clippy --all-targets -- -D warnings` + `spike-desktop-iced` compile | **Verified** | **Verified** | **Verified** |
| Wire path & collision defense (`INV-FS-01`: `\`, `CON.txt`, NFC/NFD, prefix) | **Verified** | **Verified** | **Verified** |
| CBOR bounds, secret redaction, Iroh LAN handshake & stolen-cert reject | **Verified** | **Verified** | **Verified** |
| `bao-tree` & `iroh-blobs` roundtrip + 50% range resume | **Verified** | **Verified** | **Verified** |
| Egress `filter_external_remotes_for_inodes` & `Unsupported` unit tests | **Verified** | **Verified** | **Verified** |
| Process-attributed live egress (`EgressMonitor` `/proc/self/fd`) | **Verified** *(socket-snapshot scope)* | **Unverified** (`Unsupported`) | **Unverified** (`Unsupported`) |
| Sender source integrity (`O_NOFOLLOW`, mutation & symlink swap) | **Verified** | **Verified** (`#[cfg(unix)]`) | **Unverified** (excluded on Windows) |
| Confinement (`cap-std`), atomic no-clobber (`renameat2`), crash recovery | **Verified** (`#[cfg(target_os = "linux")]`) | **Unverified** (`renameatx_np`/`F_FULLFSYNC` unimplemented) | **Unverified** (handle-based `FileRenameInfoEx` unimplemented) |
| Interactive desktop UI (Wayland, idle CPU/RAM/VRAM, file picker) | **Verified** (`logos`) | **Unverified** (no macOS hardware) | **Unverified** (no Windows hardware) |
| Physical two-machine LAN discovery & firewall testing | **Unverified** (single host so far) | **Unverified** | **Unverified** |
| OS secret storage (`keyring` / `oo7`) | **Unverified** (scheduled for M1.1) | **Unverified** | **Unverified** |
