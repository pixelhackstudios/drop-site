# DropSite — Modularity & Architectural Boundaries

## 1. Spike Lifecycle & Retirement

Spikes exist to resolve specific technical uncertainties before production implementation. Once a spike has fulfilled its purpose and its relevant contracts are covered by production tests, retire it from active development and routine verification. Historical experiments must not become permanent maintenance obligations.

- **Isolation:** Active experimental prototypes live strictly inside `spikes/` (separate Cargo workspace `spikes/Cargo.toml`) and must never be imported by production crates (`crates/*`, `apps/*`).
- **Retired Phase 0 Spikes (archived in Git history through commit `1c31b2d`):** `spikes/transport-streaming` and `spikes/fs-safety` have been retired following M1.1/M1.2 production coverage (`dropsite-identity`, `dropsite-protocol`, `dropsite-transport`, `dropsite-transfers`, `dropsite-core`). Phase 0 research findings, benchmarks, and ADRs remain preserved in `docs/phase0_evidence_report.md` and `docs/decisions/`.
- **Active Experimental Reference:** `spikes/desktop-iced` is retained as an isolated reference until M1.5 desktop UI implementation and is excluded from default `make lint` / `make test` targets (verified via dedicated `make check-spikes` / `make lint-spikes` targets and manual/path-filtered CI).

## 2. Approved M1 Production Workspace (Five Crates + Two Apps)

When Phase 1 is authorized, production code uses a strict acyclic dependency DAG enforced automatically by `scripts/check_repo.py`:

```text
apps/desktop (UI only) ──┐
                         ├──► crates/dropsite-core (App Engine & Authoritative State)
apps/cli (Headless)   ───┘        │
                                  ├──► crates/dropsite-protocol (Versioned Wire CBOR)
                                  ├──► crates/dropsite-transport (Transport & Discovery Seam)
                                  ├──► crates/dropsite-transfers (Verified Streaming & FS Sandbox)
                                  └──► crates/dropsite-identity (Keys, Certs, SAS, Trust)
```

### Permitted Crate Dependencies

| Crate / App | Permitted Internal Dependencies | Explicitly Forbidden |
| :--- | :--- | :--- |
| `dropsite-identity` | *(none)* | Networking, async runtime, filesystem transfers, GUI crates |
| `dropsite-protocol` | `dropsite-identity` | Any I/O, transport crates (`iroh`, `quinn`, `libp2p`), GUI crates |
| `dropsite-transport` | `dropsite-identity` | Transfer/chat semantics, GUI crates; leaking third-party transport types in public API |
| `dropsite-transfers` | `dropsite-identity`, `dropsite-protocol` | Third-party transport libraries, GUI crates |
| `dropsite-core` | `dropsite-identity`, `dropsite-protocol`, `dropsite-transport`, `dropsite-transfers` | Any GUI crate (`iced`, `slint`, `winit`, `wgpu`, `rfd`, etc.) under any feature flag |
| `apps/cli` | `dropsite-core` (+ public types re-exported as needed) | GUI crates; bypassing `dropsite-core` state ownership |
| `apps/desktop` | `dropsite-core` | Direct network I/O, direct transfer disk writes, independent authoritative state |

## 3. Single Ownership of Authoritative State

`dropsite-core` is the sole owner of runtime application state. Both `apps/desktop` and `apps/cli` consume the exact same four-part contract:

1. `CoreCommand` — Expresses user/CLI intent.
2. `CommandResult` — Typed acceptance or rejection with correlation ID.
3. `CoreSnapshot` — Sequence-numbered authoritative state projection (single source of truth).
4. `CoreEvent` — Bounded, sequence-numbered transition stream. Progress events may coalesce; security prompts, trust changes, completions, and terminal errors are never dropped silently. Any subscriber lag triggers mandatory `CoreSnapshot` resync.

## 4. Deferred M2+ Extension Seams (Not Scaffolded in M1)

Future milestones extend the workspace without rewriting M1 boundaries:
- `crates/dropsite-storage` (M2) — SQLite persistence, migrations, server blob storage.
- `crates/dropsite-authz` (M2) — Server-side capability/RBAC enforcement (never trusts clients).
- `crates/dropsite-communities` (M2–M3) — Rooms, memberships, message boards, shared libraries, moderation logs.
- `apps/server` (M2) — Headless community server (+ optional opt-in, authenticated, quota-controlled member-scoped relay).
- `crates/dropsite-e2ee` (M4+) — Dedicated private-message E2EE (candidates: OpenMLS, Signal-style; selection deferred).

## 5. Automated Enforcement

`scripts/check_repo.py` (alongside `make lint` and CI) verifies:
- Standard Rust formatting via `cargo fmt --all -- --check` with stock `rustfmt` defaults (no custom formatter config to circumvent line-count guardrails), enforced strictly before source-size checks.
- Permitted Cargo dependency DAG across all feature combinations (`cargo metadata`).
- Zero GUI dependencies in `dropsite-core` or lower crates.
- Zero leakage between `spikes/` and production crates.
- Formatted source-size guardrails as a cohesion warning mechanism (decompose by responsibility, not arithmetic): ≤ 300 lines preferred (not mandatory); 301–500 lines acceptable when cohesive and readable with justification in `scripts/check_repo.py`; > 500 lines requires explicit project-owner approval.
