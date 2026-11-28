# M1.4 resume contract validation

Measured on November 28, 2026 on Linux 7.0.0-44-generic, ext4, and Rust
1.98.0. Production source matched the accepted M1.3 tree at `2390db5`.
The local governance commit was `f14b63c` and the experiment was run from
the uncommitted spike. Both lockfiles resolve Bao 0.17.0 to the same checksum.
See the commands in [README.md](README.md) and the local harness entries
`m1-4-spike-final-release-matrix` and `m1-4-spike-fragmentation-release`.

## Proof recovery and retry ownership

Persisted pre-order Bao parent hashes authenticated retained ranges against
the original root after a fresh process opened staging. Six process-exit
injections exercised the boundary before payload flush, after payload flush,
after proof flush, after checkpoint temp-file flush, after atomic replacement,
and after directory sync. The first four reopened the older 32 KiB prefix.
The last two reopened the new 64 KiB prefix. Observing the new record just
after replacement establishes process-restart visibility. Power-loss
persistence at that boundary remains unverified.

Fragmented proof validation accepted both requested clean islands. Independent
payload corruption excluded one 16 KiB group and verified the rest. A Bao
repair restored the full prefix. Corruption of the proof's top hash pair left
zero reusable bytes. A malformed prefix record was rejected. A final partial
group with an unaligned EOF round-tripped byte for byte.

The eligibility model rejected one-sided commitments and same-size differing
roots. The ownership model admitted one original-sender attempt under competing
threads, rejected receiver initiation, and prevented stale and released
sessions from entering the staging writer. Actual trust and QUIC integration
remain production work.

| Offered repair intervals | Payload bytes | Bao proof bytes | Encode/decode on local files | Recovery accepted intervals |
| ---: | ---: | ---: | ---: | ---: |
| 16 | 262,144 | 2,176 | 322 µs | 16 |
| 32 | 524,288 | 4,160 | 611 µs | 31 |
| 64 | 1,048,576 | 8,192 | 1,331 µs | 31 |

These are single release probe samples for separated 16 KiB groups. The 64
interval case is a comparison candidate. Recovery capped the retained islands
even when fragmentation was discovered inside an ordinary checkpoint prefix.
The receiver can request the complement with at most 32 intervals. The trial
counted Bao proof bytes. CBOR and QUIC control framing remain unmeasured.

## Repeated interruptions

The experiment interleaved two 128 MiB transfers with separate staging and
attempt slots. Fresh processes authenticated the retained 0, 32, 64 and
96 MiB prefixes per transfer. Each of the three interruptions came one Bao
group before the next checkpoint. All transfers finished with their complete
contents verified against the source root.

| Checkpoint batch | Elapsed | Sync operations | Total retransmitted, both transfers | Maximum uncheckpointed, per transfer | Recovery total, eight process launches |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 MiB | 2.086 s | 1,024 | 5.91 MiB | 0.984 MiB | 136 ms |
| 4 MiB | 1.028 s | 256 | 23.91 MiB | 3.984 MiB | 135 ms |
| 16 MiB | 1.866 s | 64 | 95.91 MiB | 15.984 MiB | 136 ms |

Per-transfer checkpoint metadata stayed at 8 bytes and the proof file had
a fixed logical extent of 524,224 bytes. The receiver kept three files per
transfer. Two reservations remained the peak across retained-to-active
transitions and the modeled combined peak was 269,483,920 bytes, including
payload capacity, proof and checkpoint files. Sixteen stale or released write
requests were rejected in each batch case. The quota model uses verified
logical occupancy. Production accounting still needs to measure actual
allocated blocks, inode and free-space effects, and shared budget permits.

The retransmission bound above is for ordinary interruption with usable proof.
Detected corruption can require retransmitting additional ranges.

## Folder preparation and retry

Release trials used synthetic inputs with the M1.3 4 × 512 MiB and
10,000 × 1 KiB workload sizes. Each trial ran in its own process with
a disk-backed root catalog. The trial reopened records within that process
for retry, checked retained receiver bytes, rehashed the sender's expected
source contents, and verified the final contents against the catalog. The
separate recovery probes above exercise actual process replacement.

| 2 GiB strategy | Catalog prep | First payload | Initial run to 95% | Retry | Initial source reads | Retained outboards |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Rebuild | 0.741 s | 0.922 s | 4.449 s | 1.466 s | 5.90 GiB | 0 |
| Retain all | 0.803 s | 0.803 s | 3.750 s | 1.391 s | 3.90 GiB | 8.00 MiB |
| 2 MiB cache | 0.871 s | 1.049 s | 5.097 s | 1.532 s | 5.40 GiB | 2.00 MiB |

All three retried with 107,380,736 payload bytes and 425,280 Bao proof bytes.
Each logically read 2.10 GiB from the source on retry, including source
revalidation. Revalidation took 1.221–1.315 seconds, including validation of
retained receiver bytes. The same spike's full fresh rebuild-and-send trial
took 5.208 seconds through its final checkpoint. Combined process peak RSS
was 19,396–19,512 KiB across the three resumed cases.

For 10,000 small files, the root catalog was 400,000 bytes. Each strategy
retained zero outboards and retried 512,000 payload bytes with no Bao parent
hashes. The measured retries took 0.978–1.858 seconds. The fresh case took
23.740 seconds. The trial synchronized each staged file individually, so
the timing is unsuitable for projecting batched production folder throughput.

The release runner reported warm-cache kernel I/O plus logical source reads.
For the 2 GiB trials, attributed kernel writes were about 2.02 GiB across
the three strategies, and attributed kernel reads were 0–24 KiB. Cold-disk performance remains
unverified. A cooperative preparation probe signalled at 16 MiB and returned
17 µs later. The probe injected a local abort at a read boundary. Application
cancellation latency remains unverified.

## Recommendation for production review

- Use the ordered root catalog independently of outboards. Start with
  rebuilding outboards on demand and reuse reconstructed outboards within
  the retry. Retention saved about 0.70 s before the large-folder interruption,
  but saved only 0.075 s on that retry. Rebuilding removes persistent sender
  outboard accounting and eviction. Carry the fresh-path read cost forward
  as a measured trade-off.
- Use 4 MiB as the first checkpoint batch candidate. Evaluate a short time
  cap and grouped small-file checkpoints during production verification.
  Keep 16 KiB Bao verification groups. Cap reusable islands at 31 and
  missing intervals at 32. Request retransmission of excess ranges.
- Retain only eligible work under shared byte and inode budgets plus
  per-peer and profile-wide limits. Start the production review with
  24 hours from initial interruption, two dormant records per peer, and
  eight per profile as provisional policy values. The spike exercised two
  reservations. Capacity and UX targets remain to be verified.
- Integrate durable eligibility, confined recovery, and real Core
  accounting in the single-file slice. Folder resume then extends the
  same lifecycle with the root catalog. Finish public retry and discard
  in the CLI slice.

This was a local-filesystem experiment with synthetic fixtures and synchronous
Bao I/O. Production throughput, network retransmission, multi-host behavior,
physical power loss, and native Windows/macOS durability remain unverified.
Production publication and completion uncertainty remain governed by the
existing M1.3 recovery contract.

## Local verification

The spike test suite passed all seven tests. Spike Clippy with warnings denied,
the release benchmark, and the release fragmentation probe exited 0.
Workspace `make check` and `make lint` exited 0. Two default `make test`
runs exited 2 on the existing
`test_p1_10_persistent_uncertainty_survives_second_crash_and_isolates_corrupt_entries`
assertion at line 347. The transfers suite reproduced it with default test
parallelism (45 passed, one failed). The focused test passed, and the serial
transfers suite passed all 46 tests. The debugger run observed the expected
outcome, so the cause of the default-suite failure remains unresolved.
The production code and tests in these runs match `2390db5`.
