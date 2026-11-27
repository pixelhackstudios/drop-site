# DropSite — Threat Model

## 1. Scope

This threat model covers **M1 (Two Computers on a LAN)** with forward-looking boundaries noted for **M2+ (Community Servers, Relays, Private Messaging)**.

## 2. Trust Boundaries

1. **Untrusted LAN:** Any device on the same Wi-Fi/Ethernet subnet (e.g., coffee shop, hotel, university, shared office).
2. **Transport Session vs. Application Identity:** A QUIC peer authenticating a transport key is not trusted until proof-of-possession binds it to a trusted `DeviceId`.
3. **Trusted Peer vs. Local Filesystem:** Even a legitimately paired peer (or one later compromised) must never escape `<receive_root>`, clobber existing files, or exhaust local resources.
4. **Sender Process vs. Concurrent Local Processes:** Other processes on the sender's machine may mutate, delete, or replace selected files with symlinks mid-transfer.

## 3. M1 Threat Matrix & Mitigations

| # | Threat / Attacker | Attack Vector | Mitigation / Invariant |
| :--- | :--- | :--- | :--- |
| **T1** | **Hostile LAN Neighbor (Discovery Spoofing & Flood)** | Broadcasts fake device names or floods thousands of mDNS announcements to exhaust RAM/CPU or trick user into connecting. | `INV-SEC-01`, `INV-PERF-03`: Discovery is untrusted, rate-limited, TTL-expired, and bounded (`max_discovered_peers`). |
| **T2** | **Certificate Replay / Identity Substitution** | Attacker connects with own transport key and presents a victim's valid `DeviceCertificate`. | `INV-SEC-02`: `IdentityHandshake` requires a fresh `DeviceId` signature over the TLS 1.3 session-bound (`export_keying_material`) role-bound transcript. |
| **T3** | **Active Pairing MITM & Identity Rotation Brute Force** | Attacker intercepts pairing and attempts repeated handshakes across freshly generated `DeviceId`s to force a 6-digit SAS collision. | **Global** + per-peer pairing attempt/concurrency limits, timeouts, no 0-RTT auth (`INV-NET-04`), and cryptographic validation of commitment/SAS construction before Phase 1 freeze. |
| **T4** | **Downgrade Attack** | Active MITM strips newer protocol versions or security capabilities during handshake. | Full offered version & capability lists are bound into the signed `IdentityHandshake` transcript and SAS derivation. |
| **T5** | **Path Traversal, Reserved Names & Symlink/Junction Escape** | Malicious/compromised trusted peer sends `../.bashrc`, `CON.txt`, `a\b`, symlinks, NTFS junctions, or Unicode/case collisions to write outside `<receive_root>` or overwrite files. | `INV-FS-01`, `INV-FS-02`: Strict manifest rejection, regular files/dirs only, handle/FD confinement, platform-specific atomic no-clobber finalization. |
| **T6** | **Resource & Disk Exhaustion (Aggregate Flood)** | Trusted peer sends 1,000 concurrent valid offers, oversized CBOR frames, or streams more bytes than declared. | `INV-PERF-02`, `INV-PERF-03`: Strict CBOR size/depth limits, hard per-file byte caps matching manifest, and global aggregate budgets across connections, offers, buffers, staging disk, hash workers, and open FDs. |
| **T7** | **Mid-Stream Data Corruption / Power Failure** | Attacker or flaky storage corrupts chunks; power loss leaves journal ahead of un-flushed OS cache or crashes post-finalization. | `INV-FS-03`, `INV-FS-04`: Incremental BLAKE3/Bao verification, batched durable checkpoints with directory metadata sync, crash recovery revalidation, and idempotent post-finalization recovery. |
| **T8** | **Sender Source Mutation / Symlink Swap** | Local program modifies a selected file or swaps it for a symlink to `/etc/shadow` between manifest creation and streaming/resume. | `INV-FS-05`: Source integrity invariant—open source handles safely (`O_NOFOLLOW`/reparse check), verify content consistency against manifest, abort cleanly on mutation. |
| **T9** | **Silent Cloud Egress / Privacy Leak** | Networking library phones home to public relays, Pkarr DNS, or logs sensitive keys/paths. | `INV-NET-01`, `INV-NET-02`, `INV-OBS-01`: `Builder::empty()` baseline, dual offline+monitored egress tests, strict log redaction. |

## 4. Deferred M2+ Threats (Tracked, Not Implemented in M1)

- **Malicious Relay:** Sees connection metadata/timing and can drop traffic, but cannot read or modify QUIC-encrypted payloads; mitigated by direct-first preference and optional operator-chosen community relays.
- **Compromised Community Server:** Sees non-E2EE room content; mitigated by explicit confidentiality boundaries and separate vetted E2EE for private messages (M4+).
- **Abusive Users / Malicious Reporting:** Addressed in M2–M3 via server-side `authz`, evidence-backed reporting, audit logs, and human admin controls.
