# DropSite — Security Architecture & Policy

## 1. Confidentiality Boundaries

DropSite explicitly separates three distinct security layers and documents them transparently in UI and docs:

| Scope | Mechanism | Confidentiality Guarantee |
| :--- | :--- | :--- |
| **Network Transport (M1+)** | Authenticated QUIC / TLS 1.3 + `IdentityHandshake` proof-of-possession | End-to-end encrypted and authenticated between the two connected endpoints (including over any future relay). |
| **Direct P2P Transfers (M1+)** | Authenticated QUIC + pair-first trust + per-transfer consent + BLAKE3 verified streaming | End-to-end between sender and receiver; receiver rejects tampered chunks immediately. |
| **Community Servers (M2–M3)** | Transport encryption + server-side `dropsite-authz` + local moderation | **Not E2EE.** Community servers read room messages, boards, and shared libraries to persist, search, and moderate them. |
| **Private Messages (M4+)** | Dedicated vetted E2EE protocol (deferred; candidates: OpenMLS, Signal-style) | End-to-end encrypted across offline delivery servers. Custom E2EE crypto is strictly prohibited. |

## 2. Cryptographic Primitives (Proposed for M1)

Use established, audited cryptographic primitives only:
- **Signatures / Identity (`UserId`, `DeviceId`):** Ed25519 (`ed25519-dalek` / standard library-backed crates). Keys are algorithm-tagged in wire encodings to support future algorithm agility.
- **Transport Encryption & Session Binding:** QUIC + TLS 1.3, using RFC 5705 `export_keying_material` for session binding. Replayable 0-RTT application data is forbidden for pairing, trust mutations, and transfer authorization.
- **Hashing & Verified Streaming:** BLAKE3 (`blake3` / `bao-tree` pending Phase 0 Spike A evaluation).
- **Local Keystore Encryption (Fallback):** Argon2id KDF + authenticated encryption (ChaCha20-Poly1305 / AES-256-GCM).
- **Randomness:** OS CSPRNG (`getrandom` / `OsRng`) exclusively.

## 3. Identity Semantics & Secret Storage

- A `UserId` proves control of a cryptographic root key, **not** the real-world identity of a human being.
- `DeviceId` private keys are generated per device and never leave the device.
- **OS Secret Storage:**
  - Linux: Secret Service / D-Bus keyring (evaluated in Phase 0).
  - macOS: Keychain (unverified on Linux host; requires macOS hardware verification).
  - Windows: Credential Manager / DPAPI (unverified on Linux host; requires Windows hardware verification).
- **Unavailable Keyring Policy:** If no OS keyring is available (e.g., headless Linux), DropSite must never silently write unencrypted keys to disk. Require either a passphrase-encrypted local keystore or an explicit ephemeral/test mode.

### Persistent device trust

- The file-backed store serializes reads, mutations, and legacy migration under
  a stable profile lock. Each operation reads the current records from disk.
  Processes accessing the same profile must use the same lock protocol.
- Revocation publishes a pending intent before replacing trust records. Readers
  deny devices with pending intents. If replacement or synchronization fails, retry
  revocation to complete it. A write failure before the intent can be persisted
  denies trust for that device within the requesting process. Other processes
  and restarts can observe only an intent or revocation that reached storage.
- Initial trust grants persist a denial marker before replacing trust records.
  A failed record replacement or directory sync leaves ordinary and resume
  authorization denied. A subsequent accepted pairing can finish the grant.
  The activation marker is cleared after the grant has been synchronized.
  If the marker clearance rolls back after power loss, the result is another
  denial until pairing is retried.
- Trust records use the strongest unprivileged persistence each platform
  provides (`INV-FS-03`). Linux synchronizes the record and its parent
  directory with `fsync`. macOS uses `F_FULLFSYNC` for both and falls back to
  `fsync`, without the drive cache barrier, on file systems that reject it.
  Windows (owner decision D2) writes the temporary record through a
  `FILE_FLAG_WRITE_THROUGH` handle, flushes it with `FlushFileBuffers` before
  the rename, and reopens the replaced record with `FILE_FLAG_WRITE_THROUGH`
  and flushes it again. The rename itself is issued by `std::fs::rename`
  without write-through: a handle-based write-through rename needs `unsafe`,
  which `dropsite-identity` forbids. Unprivileged NTFS has no parent-directory
  flush and a volume flush requires administrator rights, which DropSite never
  requests. On Windows a sudden power loss can therefore roll back a completed
  trust replacement, including a revocation. Hardware power-loss testing
  remains outstanding on all platforms; native CI establishes process-crash
  behavior only.
- Durability classes for a rollback after power loss:
  - Lost payload checkpoint: previously received content is retransmitted.
    Bao verification is unaffected.
  - Lost completion metadata: recovery reports an uncertain outcome; it never
    claims completion it cannot prove.
  - Lost trust revocation (security-relevant): the device reappears as
    trusted under its earlier generation, so its ordinary authorization and
    any resume record bound to that generation become valid again. A lost
    re-pairing instead restores the earlier state and denies. There is no
    unprivileged Windows mechanism to make the revocation durable against
    power loss before the call returns, and an anti-rollback marker kept in
    the same storage would roll back with it. The revived device is visible
    in the trusted list and can be revoked again. Two exposures follow and
    must not be conflated: a retained resume bound to the old generation
    stays bounded by its 24-hour eligibility period, but the restored
    ordinary trust has no such bound and persists until the user revokes the
    device again.
    Enabling persistent resume authorization on Windows at this level remains
    part of the owner-controlled release decision.
- Resume authorization requires the peer's current trust generation from a
  persistent store. An ephemeral store never authorizes resume. Every resume
  admission, activation and publication check compares the exact generation
  bound at the original admission, so a revoked and re-paired device cannot
  resume an earlier transfer. Publication is authorized at the rename itself:
  the receiver evaluates the transfer's trust requirement under the trust
  store's cross-process lock and performs the atomic rename while holding it,
  so every revocation or re-pairing in any process is ordered entirely before
  or after publication (review finding P1-14). The cancellation flag is checked again
  inside that locked section, so a cancel that arrives while the finalizer
  waits for the lock also prevents publication.
- `TrustStore::commit_if_trusted` carries this guarantee only for
  `FileTrustStore`. The trait's default implementation checks and then
  commits without a lock and is ordered only against changes made through
  the same instance. Any alternative store whose records another process or
  instance can modify must override it and hold the same lock its mutations
  take across the commit; otherwise publication is not linearized with
  revocation. Trust reads run off the async runtime under a
  shared gate. Local revocation holds that gate exclusively across the store
  update and the transfer sweep, so admission cannot race it.
- A receiver retry intent authorizes nothing. The original sender checks its
  own durable record and the receiver's trust generation, then runs its
  ordinary retry with fresh authentication and attempt binding.


## 4. `unsafe` Rust Policy

- `#![forbid(unsafe_code)]` is mandatory in `dropsite-identity`, `dropsite-protocol`, and `dropsite-core`.
- Any `unsafe` required for OS filesystem primitives (e.g., `renameat2`, `renameatx_np`, Windows handle-based rename/reparse checks) must live in tiny, isolated, heavily documented platform wrapper modules inside `dropsite-transfers` with dedicated safety tests.

## 5. Diagnostic Logging & Privacy Redaction

- All runtime diagnostics use structured Rust `tracing` events with bounded log rotation.
- **Strictly Prohibited in Logs:** Private keys, seed phrases, TLS exporter material, pairing SAS codes, raw file contents, and full sensitive user paths unless explicitly sanitized/redacted under a documented diagnostic contract.
- Wrap secret types in zeroizing, non-`Debug` (redacted `Debug`) newtypes so accidental `{:?}` logging cannot leak secrets.

## 6. Dependency & Vulnerability Governance

- `deny.toml` restricts transitive dependencies to commercially compatible permissive licenses and denies yanked crates or unreviewed advisories.
- New cryptographic or networking dependencies require explicit justification in the relevant ADR.
