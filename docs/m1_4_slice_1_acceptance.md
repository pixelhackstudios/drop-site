# M1.4 Slice 1 acceptance inventory

Status: open. Review base `42d874809938acb0c317d11db4bf459d835f0d95`;
reviewed candidate `af9e3134d2bc6c2b9965dba73defe4fa9ce39e75`.
The corrective work is local on main. The release capability remains disabled.

This inventory applies the corrective directive and independent review alongside
[the approved spike contract](../spikes/transfer-resume/README.md), the
[protocol](../PROTOCOL.md), [security policy](../SECURITY.md),
[threat model](../THREAT_MODEL.md), [invariants](../INVARIANTS.md),
[crate boundaries](../MODULARITY.md), and
[ADRs 0002, 0003, 0004 and 0006](decisions/README.md). Core owns consent,
authorization and attempt state. Identity owns persistent trust. Transfers owns
confined staging and Bao I/O. Protocol owns deterministic framing and commitments.
Retain the established checkpoint geometry, shared budgets, fresh session
binding and one sender initiation authority. Folder resume remains in M1.4 after
this slice. GUI and subsequent milestones are outside this assignment.

Commands below are arguments to `.harness/record_check.py`; evidence labels
refer to the local `.harness/evidence.jsonl`. Reviewed evidence reflects Linux
unless stated otherwise.

| ID | State and source | Oracle / evidence and remaining work |
| --- | --- | --- |
| A / P1-11 | Implemented in protocol `file_resume_wire.rs`; canonical range checks in `file_resume.rs`. | `cargo test -p dropsite-protocol file_resume`. Recheck wrapped counts 0–32, count 33, alignment, malformed input and cumulative preflight. |
| B / P1-12 | Pending-grant denial in identity `trust_persistence.rs`; Core pairing failure test exists. | `cargo test -p dropsite-core --test core_suite failed_trust_file_sync_keeps_core_pairing_and_authorization_denied`. Establish equivalent native durability and ordinary/resume denial evidence. |
| C / P1-13 | Core `transfer_trust.rs` observes active file transfers. Preparation, streaming, pre-publication and dormant startup tests exist. | `cargo test -p dropsite-core --test core_suite external_revocation`. Add negotiation, activation, repair streaming, retry finalization, revoke/re-pair and contention evidence. |
| D | Open. Core retry activation currently calls persistent generation lookup during registry ownership. | Reproduce and measure with controlled trust-store contention. Preserve revocation ordering while taking blocking I/O off the runtime. |
| E | Open. Retry carries the generation, but the common finalizer's authorization guard checks membership. | Deterministic revoke/re-pair at publication boundaries. Check the original generation at the final authorization point. |
| F / R-01 | File-handle exhaustion reproduced in Core restart regression. Fallible activation now returns the retained owner to Core with its lock and quota. | `cargo test -p dropsite-core --lib core_restarts_both_peers_and_repairs_only_missing_file_payload`; `af9e313-r01-red` exit 101 (claim count 0, expected 1). `af9e313-r01-fixed` exit 0. Workspace restart regression also exercises failed payload and proof reopening, then retries successfully. Activation revocation and cancellation coverage remain open. |
| G / R-04 | Core retains the durable claim on interruption while writing `Committed`. Restart regression verifies fresh authenticated repair when both records exist. | `cargo test -p dropsite-core --lib core_reconciles_lost_resume_ack_after_bilateral_persistence`; `af9e313-r04-red` exit 101 (missing retained claim), `af9e313-r04-fixed` exit 0. Remaining persistence and interruption boundaries are open. |
| H | Open. Protocol/Core implement original-sender retry only. | Add authenticated receiver intent, coalescing, and sender authority regression. |
| I / R-02 | Receiver and sender use shared limits of eight per profile and two per peer. Sender admission counts records under the stable profile lock. | `cargo test -p dropsite-transfers --test transfers_suite sender_resume_record_is_confined_durable_and_rejects_duplicate_id`; `af9e313-r02-red` exit 101, `af9e313-r02-fixed` exit 0. Full workspace regression also exercises the profile cap. Concurrent-process stress and sender lifecycle remain open. |
| J / R-03 | Startup and attempt eligibility checks exist in Core `resume_recovery.rs`. | Complete explicit discard, live and startup expiry, interrupted cleanup recovery, and durable release for both peers. |
| K / R-05 | Core `CoreHandle::retry_file` exists. | Add Core-owned discovery/selection and CLI retry and discard. |
| L / R-06 | Core unit test restarted both Core instances in one process. | `m14-core-restart-final` exit 0 on prior candidate. Extend CLI tests for independent process restart, abrupt interruption, durable identity, exact repair bytes and complete resource release. |
| M | Native support incomplete. Identity trust generation is gated to Linux. | Production CI run [46178095887](https://github.com/pixelhackstudios/drop-site/actions/runs/46178095887) at `af9e313`: governance and Ubuntu passed. Windows and macOS failed four resume transfer tests at generation unwrap. Need authoritative durability contracts and actual resume execution on all three platforms. |
| N | Prior candidate local workspace gates passed. | `make check`, `make test`, `make lint`; re-run after implementation. Preserve normal file/folder, identity, consent, protocol, confinement, durability and budget coverage. |
| Measurements | Prior Core test compared measured authenticated repair bytes with missing bytes. | Measure checkpoint throughput, persistence latency, CPU and memory, rebuild, retained storage and resource release, revocation observation/lock contention and runtime responsiveness. Record platform, filesystem, toolchain and workload. |
| Acceptance | Open. Linux-only test gate on the reviewed candidate. | Final local gates, exact published candidate three-platform CI, and independent review. Candidate publication requires explicit authorization. |

## Current evidence context

Linux `7.0.0-44-generic`, ext4, Rust `1.98.0 (88d9e12ae 2026-08-18)`.
The R-01 regression uses the existing loopback restart scenario plus
deterministic receiver file-permit exhaustion before repair. This is a local
Core instance restart, with no claim of separate process or power-loss evidence.

The corrective working tree passed `make check`, `make test`, and `make lint`
under evidence labels `af9e313-recovery-setup-check`,
`af9e313-recovery-setup-test`, and `af9e313-recovery-setup-lint`. These
results apply to the uncommitted corrective tree, distinct from the hosted
result on the reviewed commit. The focused `af9e313-setup-interruption` run
passed both Core restart regressions.

Next executable check: use a controlled persistent trust-store lock hold
during retry admission and measure registry availability and runtime
responsiveness. Then exercise a revoke/re-pair transition at publication
and correct the authorization boundary while preserving the profile lock order.
