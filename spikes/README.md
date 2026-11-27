# DropSite Experimental Spikes

Experimental spikes resolve specific technical uncertainties before production implementation and are retired once production crates and tests supersede them (`MODULARITY.md`).

- **Active until M1.5:** `desktop-iced/` — Isolated Iced 0.14 desktop UI reference spike (not compiled by default `make lint` / `make test`; use `make check-spikes` or `make lint-spikes`).
- **Retired (archived in Git history through commit `1c31b2d`):**
  - `transport-streaming/` — Superseded by production `dropsite-identity`, `dropsite-protocol`, `dropsite-transport`, and `dropsite-transfers`.
  - `fs-safety/` — Superseded by production `dropsite-transfers` confinement, durability, and crash-recovery suites.
  - Phase 0 measurements and architectural decisions remain preserved in `docs/phase0_evidence_report.md` and `docs/decisions/`.
