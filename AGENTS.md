# DropSite — Agent & Engineering Working Rules

DropSite is a cross-platform Rust communications ecosystem built by PIXELHACK Studios.
Every change must uphold the five governing principles:

1. **Sovereignty** — Foundational functionality must not depend on PIXELHACK infrastructure.
2. **Security** — Discovery is not identity. Identity is not authorization. Authorization is not consent.
3. **Performance** — Resource consumption must be bounded, measurable, and appropriate to the workload.
4. **Modularity** — Build what is needed today without compromising what can be built tomorrow.
5. **Usability** — Engineering complexity belongs inside the system, not in the user's workflow.

## Authoritative Documentation Map

- `MODULARITY.md` — Permitted crate DAG, ownership boundaries, spike isolation rules.
- `INVARIANTS.md` — Numbered, testable system invariants and aggregate resource budgets.
- `SECURITY.md` — Cryptographic primitives, secret storage, confidentiality boundaries, redaction, `unsafe` policy.
- `THREAT_MODEL.md` — Attacker models, trust boundaries, mitigations.
- `PROTOCOL.md` — Wire framing, ALPNs, handshakes, pairing, and transfer state machines.
- `docs/decisions/` — Architectural Decision Records (`Proposed` until verified; `Accepted` ADRs cannot be silently contradicted).

## Non-Negotiable Engineering Rules

- **Phase boundaries:** Experimental spikes live under `spikes/` only. Do not scaffold production crates (`crates/`, `apps/`) or speculative M2+ features without explicit phase authorization.
- **No unapproved GUI launches:** Agents may build and compile GUI binaries, but **must never launch a GUI window without explicit user authorization**.
- **Automated verification:** Agents run their own automated checks (`make check`, `make test`, `make lint`) via `.harness/record_check.py` and report measured outputs only. Report unavailable platforms/hardware honestly as unverified.
- **Single ownership:** Never create competing implementations or duplicate authoritative state. UI state is a projection of `CoreSnapshot`.
- **Regression-first fixes:** Reproduce defects with a failing automated test before applying a fix wherever practical.
- **Source-size guardrails:** Keep source files ≤ 300 lines; 301–500 lines requires an explicit justification comment or allowlist entry in `scripts/check_repo.py`; > 500 lines requires explicit user approval.
- **Dependency & license governance:** All transitive dependencies must remain commercially compatible (`deny.toml`). Audit new dependencies for licensing, advisories, size, and `unsafe` usage.
- **Observability redaction:** Use structured `tracing` events. Never log private keys, TLS exporter material, SAS codes, file contents, or sensitive paths.

<!-- coding-harness:start -->

# Coding harness

A claim that behavior changed needs a command result in `.harness/evidence.jsonl`.
The recorder's exit code is the command's exit code. It does not use a shell, so pipes are not recorded.

```bash
python3 .harness/record_check.py --ledger .harness/evidence.jsonl --label baseline -- <command>
```

## Commands written in this repo

- test: `make test`
- lint: `make lint`
- check: `make check`

`not detected` means no command was found in project files. Do not invent a substitute and treat it as proof.
`.harness/evidence.jsonl` is local run output.

<!-- coding-harness:end -->
