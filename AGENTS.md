# DropSite — Agent & Engineering Working Rules

## Primary Engineering Directive

**DON'T GUESS. MEASURE!**

- Investigate before diagnosing.
- Reproduce defects before fixing them wherever practical.
- Measure before optimizing.
- Measure again after changes.
- Distinguish observations, hypotheses, and verified conclusions.
- Never present unavailable or unsupported measurements as successful verification.

---

## Five Governing Principles

DropSite is a cross-platform Rust communications ecosystem built by PIXELHACK Studios.
Every change must uphold:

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

- **Technical verification ownership:** Agents own technical verification (automated tests, benchmarks, resource measurements, and routine engineering diagnostics). Do not delegate engineering verification to the project owner; the project owner owns creative direction and product acceptance.
- **Application launch authorization:** Agents are authorized to build, launch, interact with, instrument, and terminate their own application instances (including GUI windows) for development and testing. Always use isolated test data/directories, avoid disrupting the user's running applications, and terminate test processes cleanly afterward.
- **Phase boundaries:** Experimental spikes live under `spikes/` only. Do not scaffold speculative future milestones (M2+) without explicit phase authorization.
- **Recorded verification:** Agents run `make check`, `make test`, and `make lint` via `.harness/record_check.py` and report measured outputs only. Report unavailable platforms, hardware, or unsupported measurements explicitly as unverified.
- **Single ownership:** Never create competing implementations or duplicate authoritative state. UI state is a projection of `CoreSnapshot`.
- **Resource ownership follows actual resource lifetime:** Cancellation of an awaiting task does not establish termination of the underlying operation.
- **Regression-first fixes:** Reproduce defects with a failing automated test before applying a fix wherever practical.
- **Formatting & source-size guardrails:** Standard Rust formatting (`cargo fmt --all -- --check` with stock `rustfmt` defaults) is mandatory and enforced as a hard failure before source-size checks. Never compress code onto long lines or add custom formatter settings to circumvent line-count thresholds. Decompose modules by responsibility, not arithmetic: ≤ 300 lines is preferred; 301–500 lines emits an advisory warning (acceptable without an allowlist where the module remains cohesive and readable); > 500 lines requires explicit project-owner approval in `scripts/check_repo.py` or meaningful decomposition.
- **Dependency & license governance:** All transitive dependencies must remain commercially compatible (`deny.toml`). Audit new dependencies for licensing, advisories, size, and `unsafe` usage.
- **Observability redaction:** Use structured `tracing` events. Never log private keys, TLS exporter material, SAS codes, file contents, or sensitive paths.

## Execution Continuity & Acceptance Ownership

- Authorization for a milestone or slice covers the implementation, debugging, regression tests, measurements, and verification required for its acceptance.
- Maintain a persistent acceptance inventory with evidence and outstanding requirements. A passing component test, successful build, or progress report does not complete the assignment. Continue directly to the next authorized requirement.
- End execution only at complete acceptance, a genuine technical blocker, a necessary owner decision, an actual external execution constraint, or an explicit instruction to stop.
- If an external constraint ends execution, record the exact repository state, last verified evidence, outstanding requirements, and next executable action.
- These rules preserve security invariants, architectural boundaries, milestone scope, and all repository mutation authorization.

## Repository Workflow & CI Resource Governance

- Work directly on local `main` within the approved milestone or slice. Creating a branch, worktree, pull request, or merge commit requires explicit project-owner authorization.
- Commits, pushes, and merges each require explicit project-owner authorization. Local implementation, verification, and measurements within scope have standing authorization.
- DropSite is public. Standard GitHub-hosted runners do not consume the owner's private repository compute allowance. Existing production CI dispatches and reruns have standing authorization for approved work. Workflows remain manual and preserve Linux, Windows, and macOS coverage.
- Own monitoring, diagnosis, remediation, and recorded verification for production CI. Avoid redundant runs on an unchanged candidate. Experimental spike workflows, larger billable runners, and material CI infrastructure changes require separate authorization.
- Record the exact verified candidate SHA for final native acceptance. Candidate commits and pushes remain separately authorized.


## Cross-Platform Engineering & CI Accountability

DropSite is a cross-platform product. Successful Linux execution alone does not establish cross-platform correctness.

- **Platform API verification:** Before implementing or modifying platform-specific APIs, FFI bindings, filesystem primitives, or conditional compilation paths, verify the exact contracts against authoritative OS documentation and the dependency versions in `Cargo.lock`. Do not implement platform-specific behavior from memory or assumption.
- **Platform-conditional audit:** Before declaring a change ready, inspect all affected `#[cfg(...)]` paths, imports, dependencies, access flags, handle-sharing semantics, structure layouts, error handling, and filesystem assumptions.
- **Portable regression design:** Tests must not depend on incidental filesystem behavior, scheduling order, timestamp precision, inode allocation patterns, or host-specific defaults unless those behaviors are the explicit subject of the test.
- **Failed tests are evidence:** When a test exposes an unexpected platform behavior, investigate whether it also invalidates a production assumption. Do not modify the test solely to obtain a passing result.
- **Native verification:** Cross-compilation establishes compilation compatibility only. Native execution is required for platform-specific runtime verification. Explicitly distinguish locally verified, cross-compiled, native-CI-verified, and unverified behavior.
- **CI ownership:** Following an authorized hosted dispatch or rerun, the implementing agent owns monitoring CI through completion, retrieving failed job logs, diagnosing failures, and reporting exact outcomes. The project owner is not responsible for discovering or diagnosing routine engineering failures.
- **No weakening of verification:** Do not disable tests, suppress warnings, introduce permissive fallbacks, or weaken invariants merely to obtain a green CI result.
- **Evidence provenance:** Record the commit SHA, operating system, filesystem where relevant, toolchain version, command, exit status, and measurement boundaries.
- **CI performance:** Measure workflow duration before and after optimization. Dependency caching and targeted verification must preserve the complete milestone acceptance suite.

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
