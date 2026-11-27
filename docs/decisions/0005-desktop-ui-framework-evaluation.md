# ADR-0005: Native Desktop UI Framework Evaluation (Iced vs. Slint)

- **Status:** Proposed (Pending Phase 0 Spike B Evidence & Interactive User Evaluation)
- **Date:** 2026-11-27

## Context

DropSite requires a native, cross-platform (Linux, Windows, macOS) desktop UI—no Electron—that stays lightweight while idling in the background yet scales cleanly from M1 file transfers to future chat rooms, message boards, shared libraries, and distinctive visual styling.

## Candidates

1. **Iced 0.14+ (Primary Candidate):** Pure Rust, MIT licensed, Elm-like `State`/`Message`/`Task`/`Subscription` architecture aligning naturally with `CoreSnapshot`/`CoreCommand`/`CoreEvent`, reactive rendering by default in 0.14.
2. **Slint (Alternative Candidate):** Native Rust UI toolkit with mature styling/tooling; commercial licensing model requires careful review for proprietary distribution if selected.

## Evaluation Criteria (Phase 0 Spike B)

Iced remains a candidate until evaluated across all eight areas:
1. Idle CPU, RAM, and GPU/VRAM usage (open idle and minimized/background).
2. Frame pacing and UI responsiveness under sustained high-frequency transfer progress updates.
3. Custom styling capability for a distinctive DropSite visual identity.
4. Text selection, multi-line editing, clipboard, IME, and font rendering.
5. HiDPI, fractional scaling, and multi-monitor behavior.
6. System integration: native file dialogs (`rfd`), drag-and-drop, OS notifications, tray/background operation.
7. Accessibility (keyboard navigation, focus management, assistive tech / AccessKit status).
8. Native packaging on Linux/Windows/macOS and full transitive commercial license audit.

## Verification & Candidate Status

Per `AGENTS.md`, agents are authorized to build, launch, instrument, and cleanly terminate isolated desktop test instances for technical verification, while the project owner owns creative direction and product acceptance.

- **Current Disposition:** Retain **Iced (`0.14+`) with `tiny-skia`** as a leading desktop candidate alongside `wgpu` and Slint. Defer further renderer workload benchmarking until **M1.5**. **`AccessKit` screen-reader accessibility** remains an unresolved framework concern to resolve before finalizing `ADR-0005`.

## Measured Evidence (Phase 0 Spike B — Native Wayland Measurement on `logos` + CI `ef1c31c`)

- **Build & Footprint (`iced 0.14.0` + `rfd 0.17.2`):** Clean compilation across Linux, macOS, and Windows CI (`clippy -D warnings`: 0 warnings). Unstripped Linux `--release` binary: **24 MiB**; **396** transitive crates, 100% commercially compatible licenses.
- **Measured 10s Steady-State Idle Resources on `logos` (Wayland, NVIDIA RTX 3080 + Intel UHD 630):**
  - **`wgpu` default (RTX 3080 Vulkan, `MSAAx4`):** **0.50% idle CPU**, **212.3 MiB `VmRSS`**, **91.0 MiB `Pss`**, **53.7 MiB `Private_Dirty`**, **27 MiB VRAM**. `/proc/<pid>/smaps` confirmed ~155 MiB of the RSS comes from Vulkan/LLVM/NVIDIA shared driver mappings (`libLLVM.so.21.1` 40.8 MiB, `/dev/nvidiactl` 28.7 MiB, `libnvidia-*` ~55 MiB), while DropSite's Rust `[heap]` is only **15.1 MiB**.
  - **`wgpu` + `WGPU_POWER_PREF=low` (Intel UHD 630):** **Crashed on hybrid-GPU Wayland** (`failed to import supplied dmabufs` → `ERROR_SURFACE_LOST_KHR` → `wgpu` panic).
  - **`ICED_BACKEND=tiny-skia` (CPU software renderer):** **0.40% idle CPU**, **26.1 MiB `VmRSS`**, **18.2 MiB `Pss`**, **5.3 MiB `Private_Dirty`**, **0 MiB VRAM** (Rust `[heap]`: **2.8 MiB**).
- **Retained Open Framework Concern — Accessibility (`AccessKit`):** Upstream `iced 0.14.0` / `iced_winit 0.14.1` do **not** include `AccessKit` screen-reader integration (`accesskit=False`). Keyboard navigation works, but assistive technology support remains an explicit evaluation concern vs. Slint prior to M1.5.
- **Unverified Criteria:** Native macOS/Windows desktop rendering, HiDPI/fractional scaling across OSes, IME edge cases, and system tray/notifications remain unverified until M1.5. Remains `Proposed`.
