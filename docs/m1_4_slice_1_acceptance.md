# M1.4 Slice 1 acceptance inventory

Status: **accepted and closed** by independent review on 2026-11-30. Accepted
production candidate `780b4ee7109c67ca39a3390bb988834b873e0a46`; repository
baseline at acceptance `8af21a4bf914df643155cf550a914151e16fb68d`
(documentation only on top of `780b4ee`). Native production CI
[run 46211670816](https://github.com/pixelhackstudios/drop-site/actions/runs/46211670816)
passed governance, Ubuntu, Windows and macOS: 210 Linux, 207 Windows and 208
macOS passing test executions, independently counted. This document is now a
closed historical record; Slice 2 work is tracked separately.

## Independent acceptance

The review inspected the repository history, the complete release-activation
diff, the relevant implementation, Cargo manifests, governance checks, this
inventory and the native CI logs, and confirmed execution of the critical
regressions on all three platforms. It accepted the stalled-EOF correction,
production capability activation, test-hook feature isolation, repository
doctrine compliance and this inventory. The normal release-binary
interruption, restart and exact missing-payload repair satisfies the final
functional requirement. It identified no open Slice 1 blocking findings and
requested no further Slice 1 implementation, optimization or refactoring.

The release-binary experiment, historical interoperability, offline namespace
measurements and benchmarks are reported local evidence the review did not
rerun. The acceptance is not an exhaustive security audit.

Accepted residual limitations, explicitly unverified: physical power-loss
safety on every platform (the Windows rollback class in `SECURITY.md` is
accepted for this milestone under owner decision D2), interactive macOS LAN
discovery, offline and egress verification on Windows and macOS, and
historical interoperability in CI.

Carried into M1.4 Slice 2: the mandatory folder publication authorization
correction (see "Mandatory Slice 2 work"), and a reminder to reuse the Slice 1
resume primitives through deliberate module boundaries rather than extending
modules already near the 500-line threshold (`file_resume_wire.rs` 482,
`transfer_stream_recv.rs` 480, `transfer_inbound.rs` 464,
`resume_checkpoint.rs` 456, `folder_stream_recv_fin.rs` 451).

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
Native Windows and macOS results come from production CI; each row names
the run. The verified baseline is run 46210557213 at `7a3863e`.

## Requirements

| ID | State | Source | Oracle and evidence | Remaining |
| --- | --- | --- | --- | --- |
| A / P1-11 | Implemented | protocol `file_resume_wire.rs`, `file_resume.rs` | `cargo test -p dropsite-protocol file_resume` (`wt-h-protocol`, 7 passed), including the new `Intent` bounds | None |
| B / P1-12 | Implemented on all platforms | identity `trust_persistence.rs`, `trust_sync.rs` | `ambiguous_grant_remains_denied_until_explicit_pairing_retry` now runs on every platform (`wt-m-identity`) | None; Windows level is D2 |
| C / P1-13 | Implemented | Core `transfer_trust.rs`, `trust_gate.rs` | Preparation, streaming, pre-publication and dormant startup tests. New: revoke and re-pair at publication (`resume_trust_test`), before consent, and for dormant state while running (`resume_lifecycle_test`) | None |
| D | Fixed | Core `trust_gate.rs`; all authorization sites; `commands.rs` | `wt-d-red` exit 101: a 600 ms trust stall held the registry 597 ms. `wt-d-green`: registry wait 0 ms, retry completes. Trust I/O runs on the blocking pool; a shared gate orders admission with local revocation (gate, then registry) | None |
| E | Fixed | `trust_gate::check_transfer_authorized`, admission binding in `transfer_inbound.rs`, `transfer_outbound.rs` | `wt-e-red-membership-finalizer` exit 101 (obsolete generation published). `wt-e-consent-red-unbound` exit 101 (commitment bound the new grant). Both green | None |
| F / R-01 | Fixed | `resume_retry_receive.rs` `return_retained` | `af9e313-r01-red`/`-fixed`; claim is taken out before trust I/O and returned on denial. Local revocation while admission is blocked in a trust read cancels the attempt and releases the stage (`wt-f-revoke-activation`, 6 of 6 repeats). User cancel during activation: `user_cancel_during_retry_activation_ends_eligibility`; it exposed that the sender was never told (`cancel-activation-sender` exit 101), fixed by sending `TransferCancel` and honoring it before `Missing` | None |
| B-discard | Fixed | transfers `resume_discard.rs` | `wt-discard-red-valid` exit 101 (failed discard left an eligible record). Green: record invalidated and directory synced before deletion; remnants stay charged as `DiscardFailure`; Core retries (`failed_discard_stays_charged_until_a_retry_succeeds`) | None |
| C-sender | Fixed | transfers `resume_sender.rs` | `wt-sender-record-red` exit 101 (truncated record blocked admission). Green: temp file plus rename; reconciliation under the profile lock removes temporary and undecodable entries | None |
| G / R-04 | Implemented | `resume_initial_receive.rs`, `resume_initial_send.rs` | `core_reconciles_lost_resume_ack_after_bilateral_persistence`. Receiver-cancel ends sender eligibility (`wt-remote-cancel-red` exit 101, then green). Persist-before-send fault: `failure_after_sender_persistence_before_commit_leaves_no_receiver_state` (`sender-persist-before-commit`) | None |
| H | Implemented | protocol `Intent`/`IntentAccepted`; Core `resume_intent.rs`; `PROTOCOL.md` §7 | `receiver_intent_retries_through_the_original_sender`; across processes in `receiver_exit_at_each_checkpoint_boundary_resumes_from_the_durable_prefix`; coalescing in `concurrent_sender_retries_coalesce_into_one_attempt` | None |
| I / R-02 | Implemented | `resume_sender.rs`, `resume_capacity.rs` | Limits 8 per profile, 2 per peer. Eight OS processes racing on one profile: 2 created, 6 exhausted, 3 of 3 runs (`multiprocess-capacity-1..3`). Receiver counts dormant and live resumable receives | None |
| J / R-03 | Implemented | Core `resume_lifecycle.rs` | Startup sweep inside `start_core`; periodic sweep every 30 s; immediate sweep after local revocation. Tests: discard, live expiry, revocation and re-pairing, failed discard, receiver cancel | None |
| K / R-05 | Implemented | `CoreSnapshot::resumable_transfers`, `CoreCommand::{RetryTransfer, DiscardResumable}`; CLI `resumable`, `retry`, `discard` | `wt-k-cli-suite`; process tests below | None |
| L / R-06 | Implemented | `apps/cli/tests/cli_suite/cli_resume_process_tests.rs` | `wt-l-cli-process-3`, `wt-m-cli-process`: separate CLI processes, SIGKILL of both peers, persistent keystore and trust, exact repair, byte-for-byte output, no remaining records or stages. Receiver exit at four checkpoint boundaries resumes from the expected durable prefix | Physical power loss not performed |
| M | Natively verified in CI | identity `trust_sync.rs`; Linux gates removed from `FILE_RESUME_SUPPORTED` and resume tests | CI run [46187984483](https://github.com/pixelhackstudios/drop-site/actions/runs/46187984483) at `7249f2d`: governance, Ubuntu, Windows and macOS passed; each platform ran all 24 resume tests, including the separate-process CLI tests | macOS mDNS discovery stays an existing non-blocking diagnostic (Local Network Privacy on headless runners). Physical power loss untested |
| N | Passing locally and in native CI | Workspace | `boundary-final-*`, `macos-remediation-*`; CI run 46210557213 at `7a3863e` (622 native test executions per the independent review) | None |
| P1-14 | Fixed | Core `publication_guard.rs`; transfers `finalize_transfer_durable_guarded`; identity `commit_if_trusted` | `p1-14-red` exit 101 (external revoke or re-pair at the rename published `payload.bin`). Green: the rename runs under the trust store lock. `p1-14-identity`: an external revoke waits for an in-progress commit. Natively green on all three platforms | None |
| P1-15 | Fixed | Core `resume_lifecycle::DiscardOutcome`, `resume_commands.rs`; CLI | `p1-15-red` exit 101 (failed invalidation reported `accepted: true`). Outcomes: completed, cleanup pending (`CLEANUP_PENDING=1`), invalidation failed, uncertain. Worker panics are surfaced, not success | None |
| P1-16 / D5 | Fixed | transfers `resume_ownership.rs`; Core `resume_recovery.rs` | `p1-16-red` exit 101 (a second identity deleted the stage). Green: owner identified before locking; foreign stages never locked, charged or deleted (`PreservedForeignResume`) | None |
| P2-01 | Fixed | Core `TransferView::resume_id_hex`; CLI `retry_terminal` | `p2-01-red` exit 101 (newest unrelated terminal record reported). Green: first record for the requested ID after the pre-command terminal sequence; broadcast lag rescans the snapshot | None |
| D2 | Implemented, documented limitation | identity `trust_sync.rs`; `SECURITY.md` | Temporary record written through `FILE_FLAG_WRITE_THROUGH`, flushed before and after rename, replaced record reopened write-through. Compiled and tested natively on Windows (run 46205192404). The rename is not issued write-through (needs `unsafe`); no unprivileged directory flush exists | Power-loss safety of revocation is not claimed; `SECURITY.md` states the rollback class and that resume expiry does not bound restored ordinary trust |
| D3 | Implemented | transfers `resume_stream.rs` `CHECKPOINT_MAX_AGE` | `d3-red` exit 101 (first checkpoint at 4,177,920 bytes on ~1 MiB/s). Green: 1,966,080 bytes. Wall-clock deadline, including during stalls and before EOF: see closure items | None |
| D4 | Implemented | protocol `Decline`/`Declined`; Core `resume_capacity.rs`, `resume_initial_*` | `d4-sender-red` exit 101 (transfer cancelled `StorageError`). Green: sender- and receiver-capacity fallbacks, interrupted mid-stream, leave no resume state; existing records are not evicted; protocol rejects decline after commit and in retries | None |
| Attempt ownership | Verified | receiver stage lock | Two independent sender Cores on one profile retry one ID concurrently: exactly one completes, one file published (`cross-core-attempt-1..3`) | None |
| Interop | Verified locally | `cli_interop_tests.rs` (opt-in) | Current CLI (advertises resume) with M1.2 `23cab50`: file both directions (`interop-m1_2-23cab50`). With M1.3 `2390db5`: file and folder both directions (`interop-m1_3-2390db5`)  Repeated after activation (`activation-interop-m1_2`, `-m1_3`) | Not run in CI (needs historical binaries) |
| Offline LAN | Verified on Linux | `resume_offline_lan_test.rs` (namespace) | Unprivileged namespace with only `lo` and `10.77.0.1/24`: LAN-only binding, mDNS on, interrupt, restart, retry, byte-identical output; egress 105 samples, no external remotes (`offline-lan-netns-mdns`). Negative control refuses on a connected host | Linux only. The socket-snapshot monitor cannot exclude single unconnected UDP datagrams between samples |
| mDNS lifetime | Fixed | Core `engine.rs` discovery task | Found by the offline evidence: with mDNS on, a shut-down Core kept 2 strong references after 60 s (`mdns-release-probe-host`, `-netns`). Discovery now has a stop signal: released immediately (`mdns-release-probe-netns-fixed`) | None |
| Release gate | Enabled | `config.rs` `FILE_RESUME_SUPPORTED = true`; fault hooks behind `resume-test-hooks`, rejected by `scripts/check_repo.py` outside dev-dependencies | See "Release activation" | None |

Fixed in passing: the receiver and folder finalizer authorization early return
reported a clean cancel when staging cleanup failed (`P1-17`). Exposed when the
gate shifted timing in `test_p1_17_core_receiver_surfaces_staging_cleanup_failures_in_snapshot`.

## Closure items from independent reviews

| Item | Result | Evidence |
| --- | --- | --- |
| Cancel while the finalizer waits for the publication lock | Defect reproduced and fixed. A cancel landing during the lock wait still published (`publication-lock-cancel-red` exit 101). The cancellation flag is now rechecked inside the locked section before the rename | `cancel_while_waiting_for_the_publication_lock_prevents_publishing`, `publication-lock-cancel-green` |
| Pending authenticated data on a stalled stream | Defect reproduced and fixed. After a 3 s stall the durable prefix was 0 (`stall-checkpoint-red`). The age trigger is now a wall-clock deadline raced against the decoder: 1,032,192 bytes (63 complete groups of a 1 MiB prefix) persisted during the stall | `stalled_stream_checkpoints_pending_authenticated_data`, `stall-checkpoint-green`. 256 MiB with resume after the change: 274–293 MiB/s, 64 checkpoints (`timer-measure-ext4-with-resume-1..3`) |
| Retention capacity during retained-to-active retry | Defect reproduced and fixed. During activation the claim left the dormant registry uncounted, so two more admissions for the peer succeeded (`retry-capacity-red`). The slot now moves to the live set under the same lock | `activating_retry_keeps_its_retention_slot`, `retry-capacity-green` |
| Native CI on `f3d9813` ([run 46206050905](https://github.com/pixelhackstudios/drop-site/actions/runs/46206050905)) | macOS failed four tests at the shared `interrupt()` fixture assertion `checkpointed_prefix >= 4 MiB`, which encoded the byte-only policy. Reproduced under a 15% CPU quota (prefix 4,145,152; `macos-fixture-repro-cpuquota-15%`). The fixture now requires a nonzero, group-aligned prefix short of the file; the CLI boundary tests assert exact prefixes from a test-hook checkpoint log. The separate-process CLI tests did execute and pass on macOS in that run (correction from the independent review). Verified at `7a3863e` | `macos-fixture-fixed-cpuquota-15-*`, `cli-process-exact-prefix-cpuquota-25`, run 46210557213 |
| Final authenticated batch while awaiting clean EOF | Defect reproduced and fixed (review source finding). With the whole response delivered and no EOF, only 4,194,304 of 5,242,887 bytes were durable after the deadline (`stalled-eof-red`). The EOF wait now races the same deadline; all 5,242,887 bytes are checkpointed, and the receive still does not complete without clean EOF | `stalled_eof_checkpoints_the_final_authenticated_batch`, `stalled-eof-green`; native at `780b4ee` (run 46211670816) |
| Alternative `TrustStore` implementations | Documented | `SECURITY.md`: only `FileTrustStore` linearizes publication; other shared stores must override `commit_if_trusted` |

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
| Ordinary transfer A/B, interleaved, same host | reviewed base `ddee83f` 340–353 MiB/s; candidate 338–349 MiB/s; no attributable regression (earlier 369–390 was host state) | `ab-base-*`, `ab-cur-*` |
| 256 MiB with resume after D3 | 272–277 MiB/s, 64 checkpoints | `d3-measure-ext4-*` |
| 256 MiB with resume, wall-clock deadline | 274–293 MiB/s, 64 checkpoints | `timer-measure-ext4-with-resume-1..3` |
| Registry availability under a 600 ms trust stall | 0 ms wait (was 597 ms); timer lateness ≤ 30 ms, debug build, 2 workers | `wt-d-red`, `wt-d-green` |

The approved policy (D3) checkpoints at 4 MiB or when the oldest pending
authenticated leaf is two seconds old, as a wall-clock deadline. Byte-only
spacing would have been 4 MiB divided by the rate: about 41 s at 100 KiB/s.
The 256 MiB peak RSS figures are whole-process values for two Cores in one
test process.

## History: native CI at `9d4f8c5`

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
`wt-ci1-fix-test`, `wt-ci1-fix-lint`. Both corrections were committed as
`7249f2d` and accepted by the first independent review.

## Owner decisions

The project owner approved D2 (strongest unprivileged Windows persistence,
with the power-loss limitation documented), D3 (4 MiB or two seconds) and D4
(ordinary-transfer fallback). D5 is the P1-16 ownership correction. All are
implemented and natively verified at `7a3863e`. Release activation is the
owner's decision; the independent review recommends it with the Windows
power-loss limitation retained.

## Release activation

The activation candidate sets
`FILE_RESUME_SUPPORTED = true`. Advertisement still requires a persistent
profile and bilateral support; ephemeral identities never resume. Core's test
feature is renamed `resume-test-hooks` and only forwards the fault hooks;
governance rejects it, and the retired `unreleased-file-resume` name, outside
dev-dependencies and default features.

| Check | Result | Evidence |
| --- | --- | --- |
| Normal release binary carries no fault hooks | `target/release/dropsite-cli` contains neither `DROPSITE_TEST_EXIT_AT_CHECKPOINT` nor `DROPSITE_TEST_CHECKPOINT_LOG`; the test build contains both | `grep -c` on both binaries |
| Normal release binary resumes | Two release CLI processes, interactive consent on stdin, no test flags, unthrottled 1 GiB file on ext4. Both processes SIGKILLed after the first durable checkpoint; both profiles listed the retained transfer (4,194,304 checkpointed); after restart, a sender `retry` repaired exactly 1,069,547,520 bytes, SHA-256 matched, no records remained | `release-binary-interrupt-restart-retry` |
| Workspace with the gate open | `make check`, `make lint`, `make test` pass | `activation-final-check`, `-lint`, `-test` |
| Historical peers with the gate open | M1.2 and M1.3 interop pass in both directions | `activation-interop-m1_2`, `-m1_3` |
| Native CI of the activation candidate | Governance, Ubuntu, Windows and macOS passed at `780b4ee`, including the stalled-EOF regression on all three platforms; the macOS mDNS diagnostic remains a non-blocking failure | run 46211670816 |

## Mandatory Slice 2 work

- Folder publication authorization: `folder_stream_recv_fin.rs` checks trust
  before the blocking folder finalizer and does not hold the trust lock across
  the directory rename. This is the same check-then-rename gap P1-14 closed
  for single files, for ordinary membership. It predates M1.4 and is not
  changed here; it must be corrected with folder resume.

## Not covered

Physical power loss on every platform; process-crash behavior only is
verified. Interactive macOS LAN discovery (the headless mDNS diagnostic still
fails under Local Network Privacy). Offline LAN and egress evidence on Windows
and macOS. Historical interoperability in CI.
