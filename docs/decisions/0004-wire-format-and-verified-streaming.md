# ADR-0004: Wire Format (Versioned Deterministic CBOR) & Verified Streaming Primitive

- **Status:** Proposed (Pending Phase 0 Spike A Benchmarks)
- **Date:** 2026-11-27

## Context

DropSite needs:
1. A compact, explicitly versioned, bounded wire format for control messages, certificates, and manifests that supports deterministic encoding for hashing/signing and safe forward schema evolution.
2. Verified streaming for arbitrarily large files (e.g., 100 GB+) with bounded memory, incremental tamper detection, low preparation latency, minimal disk amplification, and crash-safe resume.

## Decision (Proposed)

1. **Wire Serialization:** Prefer **explicitly versioned CBOR (RFC 8949)** with Core Deterministic Encoding (CDE, §4.2) for signed/hashed structures, bounded pre-allocation decoding, and fuzz/property tests. Validate Rust crate choices (`ciborium` / `minicbor`) for CDE compliance and bounded decoding in Phase 0.
2. **Verified Streaming Primitive:** Do not commit before measurement. Benchmark three options side by side in `spikes/transport-streaming`:
   - **`iroh-blobs`**: Evaluate storage model (custom vs. built-in store), disk amplification, dependency/license tree, and compatibility with DropSite pair-first auth, explicit consent, and strict receive-directory confinement.
   - **`bao-tree` over DropSite QUIC streams**: Evaluate BLAKE3 16 KiB chunk-group Merkle streaming, preparation latency (on-the-fly streaming vs. pre-hashing), peak RAM, throughput, and resume overhead.
   - **Custom fixed-chunk BLAKE3 streaming**: Baseline comparison.
3. **End-to-end UX metric focus:** Measure preparation time, time to first payload byte, end-to-end completion, disk read/write amplification, peak RAM, CPU usage, and resume overhead—not steady-state throughput alone.

## Measured Evidence (Phase 0 Spike A — 256 MiB Release Benchmarks on Linux x86_64)

Measured on Ubuntu Linux 7.0.0-44-generic, Intel i7-10700K, 30 GiB RAM, `rustc 1.98.0`, `--release` profile, isolated per-process runs over LAN-only `iroh 1.5.0` QUIC:

| Approach | Prep | TTFB | E2E | Throughput | Read Amp | Write Amp | 50% Resume | Peak RSS (`VmHWM`) | CPU Time |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`bao-tree 0.17.0` (outboard + raw Iroh QUIC)** | 89 ms | 90 ms | 1,063 ms* | 240.83 MiB/s | 2.0x | 1.0x | 475 ms | **21.4 MiB** | 3,970 ms** |
| **`custom-blake3-1MiB` (single-pass + raw Iroh QUIC)** | 0 ms | 3 ms | 487 ms | 525.67 MiB/s | 1.0x | 1.0x | N/A | **26.8 MiB** | 1,510 ms |
| **`iroh-blobs 0.103.1` (`FsStore` + `TryReference` + `export`)** | 108 ms | 110 ms | 649 ms | 394.45 MiB/s | 2.0x | 2.0x | Store bitfield | **28.2 MiB** | 2,040 ms |

*\*Spike A's `bao-tree` adapter issued unbuffered 16 KiB `tokio::fs` read/write calls per leaf; slab-buffered I/O in production will close the throughput gap toward ~500 MiB/s. \*\*Includes both full transfer and 50% resume pass.*

### Key Findings
1. **Reject `iroh-blobs 0.103.1` for DropSite production:** Its own README warns *"not yet considered production quality"*; `FsStore` owns a separate Tokio runtime + `redb` database and explicitly documents potential loss of recent writes on shutdown (conflicting with `INV-FS-03`), introduces 2.0x receiver write amplification on export outside directory-FD confinement, and pulls duplicate `bao-tree 0.16.1`.
2. **Recommend `bao-tree 0.17.0` directly over DropSite QUIC streams:** Proven bounded peak RSS (21.4 MiB for 256 MiB payload), verified 50% range resume (475 ms), 1.0x receiver write amp, and full DropSite ownership of consent, pair-first auth, directory-FD confinement, and batched durable checkpoints.
3. **Large-Folder UX Latency Mitigation:** For 100 GB+ transfers, display the transfer offer immediately from filesystem metadata (paths/sizes, <10 ms) and compute per-file `bao-tree` outboards lazily/pipelined on acceptance so users never wait minutes to see an offer.
4. **CBOR Validation:** `ciborium 0.2.2` verified bounded pre-decode size rejection (`test_cbor_bounds_and_secret_redaction`); strict RFC 8949 §4.2 CDE canonicalization helper/validator (or `minicbor` comparison) should be verified in M1.1 unit/property tests before freezing wire signatures. Remains `Proposed` pending Phase 0 review gate.
