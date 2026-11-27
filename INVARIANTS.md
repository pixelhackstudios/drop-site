# DropSite — Non-Negotiable System Invariants

Every invariant below is a testable engineering contract, not a prose aspiration. Violations are P1 defects.

## Sovereignty & Network Invariants

- **INV-NET-01 (Offline LAN Functionality):** In LAN mode, discovery, pairing, file/folder transfer, resume, and reconnect must succeed with zero internet connectivity (verified in isolated network namespaces).
- **INV-NET-02 (Zero Unauthorized Egress):** In LAN mode with internet available, DropSite must make zero outbound external connections or DNS/relay/Pkarr queries across startup, idle, discovery, transfer, reconnect, interface change, and shutdown.
- **INV-NET-03 (Explicit Interface Policy):** Virtual/VPN/container interfaces are excluded from automatic multicast discovery by default unless explicitly enabled by the user.
- **INV-NET-04 (No 0-RTT Replayable Auth):** Pairing confirmation, trust changes, and transfer authorization must never be accepted over replayable QUIC 0-RTT application data.

## Identity, Trust & Authorization Invariants

- **INV-SEC-01 (Discovery ≠ Identity):** Unauthenticated discovery broadcasts are routing hints only and never establish identity, trust, or authorization.
- **INV-SEC-02 (Cryptographic Proof of Possession):** A transport connection becomes a verified `DeviceId` only after verifying both a valid `DeviceCertificate` signed by `UserId` and a `DeviceId` signature bound to the active TLS 1.3 session (`export_keying_material`) and canonical role-bound handshake transcript.
- **INV-SEC-03 (Identity ≠ Authorization ≠ Consent):** Untrusted peers cannot deliver transfer manifests or write a single byte to disk (pair-first in M1). Trusted peers still require explicit user consent per transfer before any payload data is stored.
- **INV-SEC-04 (Device-Specific Trust in M1):** Trusting one `DeviceId` never automatically authorizes other devices claiming the same `UserId`.
- **INV-SEC-05 (Secret Protection):** Private keys must be stored in OS secure storage where available; unavailable keyrings must never silently degrade to plaintext key files.

## Filesystem, Durability & Source Integrity Invariants

- **INV-FS-01 (Strict Path & Manifest Confinement):** Reject any manifest containing absolute paths, `\` separators, `.`/`..`, NUL/control chars, Windows-forbidden chars, trailing dots/spaces, drive/UNC/ADS prefixes, Windows reserved names (bare or with extensions such as `CON.txt`), case/Unicode NFC-NFD collisions, file/dir prefix collisions, or any non-regular/non-directory entry (symlinks, hardlinks, junctions, reparse points, FIFOs, devices).
- **INV-FS-02 (Confinement Separate from No-Clobber):** Incoming writes must remain confined within `<receive_root>/.dropsite-staging/` using race-resistant handle/directory-FD operations where supported; destination finalization must never overwrite an existing file or directory and must fail safely if atomic no-clobber is unsupported by the filesystem.
- **INV-FS-03 (Crash-Consistent Checkpoints & Honest Durability):** Verified ≠ Written ≠ Durably Committed. Application-level completion requires demonstrated durability: (1) payload `sync_data`/flush, (2) journal write + sync, (3) atomic journal replace, and (4) parent directory metadata sync where the OS provides a non-elevated user-mode guarantee (Linux `fsync(dir_fd)`, macOS `F_FULLFSYNC` on APFS). Where the OS cannot establish unprivileged parent-directory durability (e.g., Windows NTFS without an administrative volume flush), DropSite must execute the strongest documented unprivileged flush contract (`FlushFileBuffers` pre- and post-rename + `FILE_FLAG_WRITE_THROUGH`) and surface the weaker platform durability level explicitly rather than falsely reporting POSIX directory-sync parity. Crash recovery must revalidate any uncheckpointed or suspect ranges.
- **INV-FS-04 (Post-Finalization Crash Recovery & Recycled Identity):** If finalization moves content into `<receive_root>` and the process crashes before committing transfer completion state, recovery must not duplicate, overwrite, or discard the finalized content. Because filesystem identities (`(dev, ino)` on POSIX, `FileIndex` on Windows) can be recycled after deletion, recovery must require stronger persistent identity evidence (including creation/birth time and link-count checks alongside identity, length, and cryptographic content hash) and surface an explicitly uncertain recovery outcome rather than claiming certainty whenever the filesystem cannot rule out identity recycling.
- **INV-FS-05 (Sender Source Integrity):** Outgoing transfers may only transmit authorized source content consistent with the accepted manifest. Source file mutation, deletion, symlink substitution, or directory change (including between initial transfer and resume) must be detected and aborted safely with a clear error.

## Performance & Aggregate Resource Invariants

- **INV-PERF-01 (No Arbitrary File-Size Caps):** DropSite must never impose artificial total file-size caps (e.g., 100 GB+ files must succeed when disk space and target filesystem support them).
- **INV-PERF-02 (Bounded Streaming Memory):** Peak transfer RAM must remain bounded and independent of total file or folder size.
- **INV-PERF-03 (Aggregate Resource Budgets):** Enforce explicit, configurable global budgets across all concurrent activity, accounting for actual application-owned buffer capacities (read/write/outboard/preparation slabs), cloned and outboard file handles, and preparation workers—explicitly distinguished from separately bounded transport buffers:
  - Concurrent connections (`max_connections`)
  - Pending incoming transfer offers (`max_pending_offers`)
  - Global streaming buffer pool (`max_stream_buffer_bytes`)
  - Aggregate staging disk reservation (`max_staging_bytes` / free-space floor)
  - Hashing & verification concurrency (`max_hash_workers`)
  - Simultaneously open file handles (`max_open_files`)
  - Discovery peer table & announcement rate (`max_discovered_peers`, rate cap)
  - Pairing attempts (both **global** and **per-peer** attempt/concurrency limits)

## State & Observability Invariants

- **INV-STATE-01 (Single Authoritative State):** `dropsite-core` owns all authoritative state via `CoreSnapshot`; UI lag recovers via snapshot resync without silent loss of security/completion/error state.
- **INV-OBS-01 (Bounded, Redacted Diagnostics):** Structured `tracing` output must be bounded/rotated and must never emit private keys, TLS exporter secrets, SAS values, raw file contents, or unauthorized sensitive paths.
