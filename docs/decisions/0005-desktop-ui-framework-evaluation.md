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

## Execution Constraint

Agents build and statically audit `spikes/desktop-iced` (compile time, binary size, license tree, widget/API capability) **without launching any GUI window**. Interactive visual, HiDPI, text/IME, and idle GPU measurements require explicit user authorization and execution.

## Measured Evidence (Phase 0 Spike B — Static & Build Audit, No GUI Launch)

- **Build & Footprint (`iced 0.14.0` + `rfd 0.17.2`, `--release`):**
  - Clean compilation with zero clippy warnings (`cargo clippy --all-targets -- -D warnings`).
  - Unstripped Linux release binary size: **24 MiB**.
  - Transitive dependencies: **396 crates**; 100% passed `scripts/check_repo.py` commercial license verification (0 errors, 0 warnings; dual-licensed crates allow choosing MIT/Apache-2.0).
- **Architecture Fit (Verified in `spikes/desktop-iced`):** `CoreCommand` / `CommandResult` / `CoreSnapshot` / `CoreEvent` wired cleanly via `Subscription::run_with` (with `RecvError::Lagged` -> `ResyncSnapshot` recovery), `Task::perform`, `rfd::AsyncFileDialog`, `window::Event::FileDropped`, custom `Theme::custom` dark palette, and `text_editor` multi-line widget.
- **Rendering Defaults Confirmed (`iced-0.14.0/Cargo.toml`):** Reactive rendering is enabled by default (`unconditional-rendering` off), with both `wgpu` (GPU) and `tiny-skia` (CPU fallback) available.
- **Important Gap Identified — Accessibility (`AccessKit`):** Source audit of `iced 0.14.0` and `iced_winit 0.14.1` confirmed **no `accesskit` crate integration** (`accesskit=False`). Keyboard navigation is supported, but screen-reader / assistive-technology integration is not built into upstream `iced 0.14.0` (whereas Slint ships AccessKit support).
- **Unverified Interactive Criteria (Requires Explicit User Launch):** Idle CPU/RAM/GPU usage, frame pacing under transfer load, text/IME/clipboard feel, HiDPI/fractional scaling, system tray/notifications, and Windows/macOS native packaging remain **unverified** until Scott authorizes and runs `spikes/target/release/spike-desktop-iced`. Remains `Proposed` pending interactive check and review gate.
