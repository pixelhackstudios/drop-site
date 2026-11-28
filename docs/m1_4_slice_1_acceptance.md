# M1.4 Slice 1 acceptance inventory

Status: open. Review base `42d874809938acb0c317d11db4bf459d835f0d95`; last
commit `2a4a1f0d4fbb3ec212dd9b7972bdbb574b78f639`. The recovery work below is
uncommitted on local `main`. The release capability remains disabled.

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

Evidence labels refer to the local `.harness/evidence.jsonl`. A `red` label is
the failing reproduction recorded before the fix; for E and B the pre-fix
behavior was restored temporarily for that run only.

## Evidence context

Linux `7.0.0-44-generic`, Rust `1.98.0 (88d9e12ae 2026-08-18)`, 16 CPUs.
Routine tests use `tempfile` under `/tmp`, which is **tmpfs** on this host, so
their durability syncs never reach a disk. Earlier entries in this inventory
described that context as ext4; that was incorrect. Measurements ran with
`TMPDIR` on ext4 (`/dev/nvme0n1p2`), and each result line names its file system.
Windows and macOS have not executed this tree.

## Requirements

| ID | State | Source | Oracle and evidence | Remaining |
| --- | --- | --- | --- | --- |
| A / P1-11 | Implemented | protocol `file_resume_wire.rs`, `file_resume.rs` | `cargo test -p dropsite-protocol file_resume` (`wt-h-protocol`, 7 passed), including the new `Intent` bounds | Native CI |
| B / P1-12 | Implemented on all platforms | identity `trust_persistence.rs`, `trust_sync.rs` | `ambiguous_grant_remains_denied_until_explicit_pairing_retry` now runs on every platform (`wt-m-identity`) | Native CI. Owner review of Windows level (D2) |
| C / P1-13 | Implemented | Core `transfer_trust.rs`, `trust_gate.rs` | Preparation, streaming, pre-publication and dormant startup tests. New: revoke and re-pair at publication (`resume_trust_test`), before consent, and for dormant state while running (`resume_lifecycle_test`) | Native CI |
| D | Fixed | Core `trust_gate.rs`; all authorization sites; `commands.rs` | `wt-d-red` exit 101: a 600 ms trust stall held the registry 597 ms. `wt-d-green`: registry wait 0 ms, retry completes. Trust I/O runs on the blocking pool; a shared gate orders admission with local revocation (gate, then registry) | None |
| E | Fixed | `trust_gate::check_transfer_authorized`, admission binding in `transfer_inbound.rs`, `transfer_outbound.rs` | `wt-e-red-membership-finalizer` exit 101 (obsolete generation published). `wt-e-consent-red-unbound` exit 101 (commitment bound the new grant). Both green | None |
| F / R-01 | Fixed | `resume_retry_receive.rs` `return_retained` | `af9e313-r01-red`/`-fixed`; claim is taken out before trust I/O and returned on denial. Local revocation while admission is blocked in a trust read cancels the attempt and releases the stage (`wt-f-revoke-activation`, 6 of 6 repeats) | User cancellation during activation not separately written |
| B-discard | Fixed | transfers `resume_discard.rs` | `wt-discard-red-valid` exit 101 (failed discard left an eligible record). Green: record invalidated and directory synced before deletion; remnants stay charged as `DiscardFailure`; Core retries (`failed_discard_stays_charged_until_a_retry_succeeds`) | None |
| C-sender | Fixed | transfers `resume_sender.rs` | `wt-sender-record-red` exit 101 (truncated record blocked admission). Green: temp file plus rename; reconciliation under the profile lock removes temporary and undecodable entries | None |
| G / R-04 | Implemented | `resume_initial_receive.rs` | `core_reconciles_lost_resume_ack_after_bilateral_persistence`. Receiver-cancel now ends sender eligibility (`wt-remote-cancel-red` exit 101, then green) | Fault injection at the sender's persist-before-send boundary not separately written |
| H | Implemented | protocol `Intent`/`IntentAccepted`; Core `resume_intent.rs`; `PROTOCOL.md` §7 | `receiver_intent_retries_through_the_original_sender`; across processes in `receiver_exit_at_each_checkpoint_boundary_resumes_from_the_durable_prefix`; coalescing in `concurrent_sender_retries_coalesce_into_one_attempt` | Native CI |
| I / R-02 | Implemented | `resume_sender.rs`, `resume_recovery::can_retain` | Limits 8 per profile, 2 per peer, enforced under the profile lock | Multi-process stress not separately written |
| J / R-03 | Implemented | Core `resume_lifecycle.rs` | Startup sweep inside `start_core`; periodic sweep every 30 s; immediate sweep after local revocation. Tests: discard, live expiry, revocation and re-pairing, failed discard, receiver cancel | None locally |
| K / R-05 | Implemented | `CoreSnapshot::resumable_transfers`, `CoreCommand::{RetryTransfer, DiscardResumable}`; CLI `resumable`, `retry`, `discard` | `wt-k-cli-suite`; process tests below | None locally |
| L / R-06 | Implemented | `apps/cli/tests/cli_suite/cli_resume_process_tests.rs` | `wt-l-cli-process-3`, `wt-m-cli-process`: separate CLI processes, SIGKILL of both peers, persistent keystore and trust, exact repair, byte-for-byte output, no remaining records or stages. Receiver exit at four checkpoint boundaries resumes from the expected durable prefix | Physical power loss not performed |
| M | Implemented; native resume suites pass | identity `trust_sync.rs`; Linux gates removed from `FILE_RESUME_SUPPORTED` and resume tests | CI run [46185208851](https://github.com/pixelhackstudios/drop-site/actions/runs/46185208851) at `9d4f8c5`: Windows job passed entirely, including all 24 resume tests and the separate-process CLI tests. macOS passed the same 24 resume tests | macOS and Ubuntu each failed one pre-existing timing-dependent test (below); binaries after the failure did not run there. Rerun needed on the exact candidate |
| N | Passing locally | Workspace | `wt-final-2-check`, `wt-final-2-test`, `wt-final-2-lint` all exit 0 on the final working tree | Native CI |
| Release gate | Disabled | `config.rs` `FILE_RESUME_SUPPORTED`; features `unreleased-file-resume`, `resume-test-hooks`; `scripts/check_repo.py` | `wt-release-gate-normal-*` carry neither feature; `wt-test-gate-dev-*` carry both | Activation after acceptance |

Fixed in passing: the receiver and folder finalizer authorization early return
reported a clean cancel when staging cleanup failed (`P1-17`). Exposed when the
gate shifted timing in `test_p1_17_core_receiver_surfaces_staging_cleanup_failures_in_snapshot`.

## Measurements (ext4, release build)

| Measurement | Result | Label |
| --- | --- | --- |
| 256 MiB loopback transfer, no resume, 3 runs | 369–390 MiB/s, process CPU 1.29–1.33 s, peak RSS 28.8–29.9 MB | `wt-measure-ext4-flat-*without*` |
| Same with 64 checkpoints, 3 runs | 272–284 MiB/s, process CPU 1.49–1.54 s, peak RSS 34.3–36.0 MB | `wt-measure-ext4-flat-*with*` |
| Checkpoint persist, 4 MiB batch, n=64 | p50 3.9 ms, p95 5.4 ms, max 9.3 ms; 87% of write-plus-persist time | `wt-measure-ext4-measure_checkpoint_persist_latency` |
| Checkpoint spacing at 2.06 MiB/s | p50 1.61 s, max 2.81 s between durable records | `wt-measure-ext4-measure_checkpoint_spacing_on_throttled_stream-2` |
| Sender outboard rebuild, 256 MiB | 77 ms, 80 ms CPU, 1,048,512-byte outboard | `wt-measure-ext4-measure_sender_outboard_rebuild_256mib` |
| Repair, 16 MiB file, 4 MiB checkpointed | missing 12,582,912; authenticated payload 12,582,912; Bao stream 12,632,064 (49,152 proof bytes, excludes QUIC/TLS) | `wt-measure-ext4-measure_retry_repair_and_retained_storage` |
| Retained storage | 4,218,880 bytes allocated; 16,846,784 bytes reserved; reservation 0 after completion | same |
| External revocation to cancel, n=10 | min 17 ms, p50 83 ms, max 108 ms (100 ms interval) | `wt-measure-ext4-revocation-3` |
| Trust generation read (with directory sync), n=200 | p50 10 µs, p95 10 µs, max 510 µs; membership read p50 8 µs | `wt-measure-ext4-measure_trust_generation_read_latency` |
| Registry availability under a 600 ms trust stall | 0 ms wait (was 597 ms); timer lateness ≤ 30 ms, debug build, 2 workers | `wt-d-red`, `wt-d-green` |

Byte-only checkpointing spaces durable records by 4 MiB divided by the rate:
about 1.6 s at 2 MiB/s, 4 s at 1 MiB/s and 41 s at 100 KiB/s. No approved
threshold exists for a time trigger (D3). The 256 MiB peak RSS figures are
whole-process values for two Cores in one test process.

## Native CI at `9d4f8c5`

Governance and Windows passed. Two non-resume tests failed, neither in earlier
CI history:

- macOS `test_p1_04_pre_commit_abandonment_crash_at_every_cleanup_boundary`:
  its 25 ms timer cancel can land during slow `F_FULLFSYNC` directory syncs,
  where finalize takes the earlier unhooked cancel path and returns `Ok`.
  Nothing is published, so the product behavior is correct. The test now cancels from the
  sync-progress callback once every directory is synced.
- Ubuntu `test_e2e_folder_transfers_empty_nested_large_unicode_collision_and_egress`:
  it requires progress events, which coalesce every 50 ms, for a 3 MiB folder,
  so it depends on host throughput. The test now throttles source reads to
  10 ms per 256 KiB slab.

Neither reproduced locally in 15 isolated or 6 full-suite runs pinned to two
CPUs; the fixes pass 16 of 16 pinned repeats and the gates `wt-ci1-fix-check`,
`wt-ci1-fix-test`, `wt-ci1-fix-lint`. They are uncommitted.

## Owner decisions and blockers

- **D1, blocker:** a full green three-platform run needs the two test fixes
  committed and pushed. Commits and pushes require explicit authorization.
- **D2:** Windows trust records use `FlushFileBuffers` before and after rename.
  Unprivileged NTFS has no directory flush, so power loss can roll back a trust
  replacement, including a revocation. This follows `INV-FS-03` and is stated in
  `SECURITY.md`. Confirm that resume may be enabled at that level.
- **D3:** a time-based checkpoint trigger needs an approved interval.
- **D4:** reaching the retained-record limit fails a new resumable transfer
  instead of falling back to an ordinary one (existing behavior).
- **D5:** two identities sharing one receive directory: startup recovery
  discards the other identity's retained stage as ineligible (existing
  behavior, found by a test mistake).

## Not covered

Physical power loss. Separate user-cancellation-during-activation and sender
persist-before-commit fault regressions; a sender-only record is bounded by
the per-peer limit and expires or can be discarded. Multi-process capacity stress. Folder
streaming-phase cleanup reporting (`P1-17`) was not changed. Independent review.
