# DropSite — Wire Protocol Specification (v1)

> [!NOTE]
> **Status:** §1–§4 are approved and verified in M1.1. §4 adopts the established Vaudenay / ZRTP (RFC 6189) commit-then-reveal SAS structure; no third-party external cryptographic audit has been performed yet. §5 (Single-File Transfers) is finalized for M1.2. §3.1 (v2 Extensible Capability Handshake) and §6 (Folder Transfers) are implemented for M1.3 (Slice 1 protocol/validation, Slice 2 filesystem/streaming, and Slice 3 Core/CLI integration). Section 7 specifies the M1.4 single-file retry wire path.

## 1. Transport Layer Contract

- **ALPN:** `/dropsite/1`
- **Transport Properties Required:** Reliable, ordered, multiplexed bidirectional/unidirectional encrypted streams (QUIC / TLS 1.3), authenticated `TransportPrincipal`, and RFC 5705 `export_keying_material(label, context)`.
- **0-RTT Prohibition (`INV-NET-04`):** Pairing confirmation, trust mutations, and transfer authorization must **never** be sent or processed in QUIC 0-RTT application data. All M1.1 handshakes run strictly after full 1-RTT QUIC handshake completion.

## 2. Framing & Serialization

- Control messages on bidirectional streams use explicit length-prefixed frames:
  `[u32 big-endian frame_len][payload_bytes]`
- Hard decode limits enforced **before** allocating payload buffers:
  - Handshake / pairing control frame max size: `16 KiB` (general control frame cap: `64 KiB`).
  - Bounded CBOR nesting depth (≤ 8) and collection item counts.
- **Serialization:** Explicitly versioned CBOR (RFC 8949). Every structure that is hashed or signed (`DeviceCertificate`, `IdentityHello`, `PairCommit` payload, handshake transcript, transfer offer, folder manifest records) uses deterministic CBOR with **RFC 8949 §4.2.3 length-first map key ordering** (preserved for M1.2 wire compatibility). Decoding enforces pre-parse byte limits, during-decode recursion limits (`from_reader_with_recursion_limit`), complete input consumption, collection item caps, duplicate-key rejection, and (for v2+ canonical frames and manifest records) exact canonical round-trip equality.

## 3. Connection Handshake & Proof of Possession (`IdentityHandshake`)

Every new connection runs `IdentityHandshake` on the initial control stream before any other protocol message is accepted:

1. **Initiator → Responder:** `IdentityHello { version: 1, role: Initiator, supported_versions, supported_caps, nonce_i: [u8; 32], cert_i: DeviceCertificate }`
2. **Responder → Initiator:** `IdentityHello { version: 1, role: Responder, supported_versions, supported_caps, nonce_r: [u8; 32], cert_r: DeviceCertificate }`
3. Both peers negotiate `(version, caps)`, reject role collision, extract:
   `tls_exporter = conn.export_keying_material(b"dropsite-v1-identity-bind", &[])` (32 bytes)
   and compute the canonical, role-bound transcript hash:
   `H_id = BLAKE3_derive_key("dropsite-v1-id-transcript", cde_cbor(alpn, negotiated_version, initiator_transport_principal, responder_transport_principal, hello_i, hello_r, tls_exporter))`
4. Both peers exchange `IdentityProof { role, sig: Ed25519::Sign(device_sk, "dropsite-v1-device-pop" || role_byte || H_id) }`.
5. Each peer verifies:
   - `DeviceCertificate` signature under its embedded `UserId` (`Ed25519`).
   - `IdentityProof.sig` under the certified `DeviceId` over `"dropsite-v1-device-pop" || peer_role_byte || H_id`.
   - Any failure immediately aborts the connection. Discovery metadata never participates in authorization.

### 3.1 Protocol Version 2 Handshake & Extensible Capabilities (M1.3 Backwards-Compatible Extension)

To preserve 100% wire compatibility with M1.2 executables (which reject unknown enum variants in `IdentityHello.supported_caps`):
- `IdentityHello.version` remains `1` (`PROTOCOL_VERSION_V1`) and `IdentityHello.supported_caps` remains frozen to `{PairingV1, StatusPingV1, SingleFileTransferV1}`.
- M1.3+ peers advertise `supported_versions: [1, 2]` (`PROTOCOL_VERSION_V1`, `PROTOCOL_VERSION_V2`) in `IdentityHello`.
- Both peers select `negotiated_version = max(local_supported ∩ remote_supported)` and hash `negotiated_version` + both complete `IdentityHello` payloads into `H_id`. Because `supported_versions` is signed inside `IdentityProof`, an active MITM cannot downgrade a `v2` session to `v1` without breaking Ed25519 PoP.
- There is **no automatic fallback to `v1`** if `v2` authentication fails.
- When `negotiated_version == 1` (e.g., M1.3 ↔ M1.2 `23cab507`), the handshake ends immediately after `IdentityProof` with session transcript `H_session = H_id`.
- When `negotiated_version == 2`, both peers immediately exchange canonical `ExtCapabilitiesV2 { caps: Vec<String> }` (`<= 64` strictly sorted unique ASCII identifiers, e.g. `"dropsite.folder-transfer.v1"`) on the already-authenticated handshake stream (Initiator then Responder). Unknown strings are preserved in transcript hashing and ignored by capability lookup.
- Both peers derive the final session transcript hash:
  `H_session = BLAKE3_derive_key("dropsite-v2-session-transcript", cde_cbor(H_id, init_ext_caps, resp_ext_caps))`
- **Unified downstream binding:** `H_session` is the single session transcript hash bound into all post-handshake operations on that connection — pairing (`H_pair`, `PairCommit`), single-file `transfer_offer_commitment`, folder `folder_offer_commitment`, and `WireTransferKey`.

## 4. Mutual SAS Pairing Protocol (Commit-Then-Reveal — M1.1 Specification)

To defeat active MITM adversaries grinding a 6-digit (`≈20-bit`) Short Authentication String (Pasini & Vaudenay 2006; ZRTP RFC 6189), pairing binds the authenticated `IdentityHandshake` (`H_id`) with an explicit **commit-then-reveal** exchange on a dedicated pairing control stream after 1-RTT completion:

### 4.1 Wire Exchange
1. **Initiator → Responder (`PairCommit`):**
   - Initiator generates fresh 32-byte CSPRNG `r_i` and sends:
     `PairCommit { pair_session_id: [u8; 16], commit_i: [u8; 32] }`
     where `commit_i = BLAKE3_derive_key("dropsite-v1-pair-commit", cde_cbor(H_id, pair_session_id, r_i))`.
   - Initiator is cryptographically committed to `r_i` *before* observing Responder's randomness.
2. **Responder → Initiator (`PairChallenge`):**
   - Responder checks global and per-peer pairing rate/concurrency limits (rejecting immediately if exceeded).
   - Responder generates fresh 32-byte CSPRNG `r_r` and sends `PairChallenge { pair_session_id, r_r }`.
3. **Initiator → Responder (`PairReveal`):**
   - Initiator opens its commitment by sending `PairReveal { pair_session_id, r_i }`.
   - Responder recomputes `expected_commit = BLAKE3_derive_key("dropsite-v1-pair-commit", cde_cbor(H_id, pair_session_id, r_i))` and verifies in constant time (`ct_eq`) that `expected_commit == commit_i`. Any mismatch terminates the connection and increments abuse counters.
4. **Canonical Role-Bound SAS Derivation (Both Peers):**
   - `H_pair = BLAKE3_derive_key("dropsite-v1-pair-transcript", cde_cbor(H_id, pair_session_id, r_i, r_r))`
   - `sas_bytes = conn.export_keying_material(b"dropsite-v1-pairing-sas", &H_pair)` (32 bytes)
   - **Unbiased 6-digit SAS (`000000`–`999999`):** Perform rejection sampling over consecutive `u32` big-endian chunks of `sas_bytes` (extending via `BLAKE3_derive_key` if needed), rejecting values `>= 4_294_000_000` (`4294 * 1_000_000`) and taking `val % 1_000_000`.
   - **Security bound:** Because `r_i` is committed before `r_r` is revealed and both are bound to `H_id` + `tls_exporter`, an active MITM is restricted to a single blind guess (`10^-6` probability per attempt).
5. **Explicit User Confirmation (`PairDecision`):**
   - Both sides display the peer's `device_label`, short `DeviceId` fingerprint, and 6-digit SAS.
   - Upon local user confirmation, a peer sends `PairDecision::Accept { mac }` where `mac = BLAKE3_keyed_hash(sas_bytes, "dropsite-v1-pair-confirm" || role_byte || H_pair)` (key confirmation), or `PairDecision::Reject`.

### 4.2 Abuse Controls, Concurrency & Asymmetric Commit Recovery
- **Global & per-peer limits (`INV-PERF-03`):** Max 1 concurrent pairing session per remote `DeviceId`, max 3 concurrent incoming pairing prompts globally, per-peer exponential backoff (5 failures / 10 min window), and a **global** untrusted pairing rate cap (defending against ephemeral `DeviceId` rotation).
- **Timeout:** Hard `120s` session timeout from `PairCommit`.
- **Simultaneous initiation tie-breaker:** If both peers initiate pairing simultaneously, the peer with the lexicographically smaller `DeviceId` keeps the `Initiator` role and the other cleanly aborts its outbound attempt and accepts the inbound `PairCommit`.
- **Asymmetric commit state machine:**
  ```text
  Idle ──► AwaitingUserConfirm ──► LocalConfirmedAwaitingPeer ──► Paired
                 │                            │
                 ├──► Rejected                ├──► Rejected (peer declined)
                 └──► TimedOut                └──► CommitUncertain (link dropped)
  ```
  **Mutual trust persistence requirement:** Durable trust is granted **only after BOTH local user acceptance AND verified remote `PairDecision::Accept { mac }`**. If a peer confirms locally (`LocalConfirmedAwaitingPeer`) and the link drops *before* receiving the remote peer's valid `PairDecision::Accept`, that peer transitions to `CommitUncertain` and **does not persist durable trust**. If Peer A receives Peer B's `Accept` and persists trust, and the link drops before Peer B receives Peer A's `Accept` (Two Generals asymmetry), Peer A holds durable trust while Peer B remains unpaired; on subsequent reconnect, Peer B rejects trust-gated operations with `ErrorCode::NotTrusted` so Peer A surfaces a deterministic **Re-pair** flow. Either side may explicitly **Unpair / Revoke** at any time.

## 5. Single-File Transfer Control & Streaming Protocol (M1.2 Specification)

Single-file transfers enforce `INV-SEC-03` (**identity ≠ authorization ≠ consent**), `INV-FS-01`–`INV-FS-05`, and `INV-PERF-01`–`INV-PERF-03`. A trusted device may send a metadata-only offer, never unsolicited payload bytes, and no staging file is created until explicit receiver consent is granted.

### 5.1 Stream Topology, Capabilities & Scoping
- **Capability negotiation:** `Capability::SingleFileTransferV1` is advertised in `IdentityHello.supported_caps` (bound into `H_id`) **only** by builds that implement full end-to-end single-file transfers. Peers must verify remote support before opening transfer streams.
- **Stream kinds:**
  - `STREAM_KIND_TRANSFER_CONTROL = 0x04` (bidirectional QUIC stream): carries versioned, length-prefixed CBOR `TransferMessage` frames (hard pre-allocation cap `64 KiB`, CBOR depth `≤ 8`) for one transfer lifecycle.
  - `STREAM_KIND_TRANSFER_DATA = 0x05` (unidirectional QUIC stream, Sender → Receiver): carries a bounded CBOR `TransferDataHeader` (max `1 KiB`) followed immediately by raw `bao-tree 0.17` validated stream bytes (`chunk_group_log = 4`, 16 KiB chunk groups) terminated by QUIC FIN.
- **Pre-decode trust gate (`INV-SEC-03`):** Upon accepting `STREAM_KIND_TRANSFER_CONTROL` or `STREAM_KIND_TRANSFER_DATA`, the receiver MUST verify that the authenticated `DeviceId` is locally trusted **before** decoding any `TransferOffer` or `TransferDataHeader` bytes. Untrusted peers immediately receive `TransferMessage::Error { transfer_id: None, code: ErrorCode::NotTrusted, ... }` (for control streams) and stream reset/stop.
- **Session-scoped wire identity:** Each transfer uses a 16-byte CSPRNG `TransferId` generated by the sender. Wire transfers are scoped strictly by `(peer_device_id, h_id, transfer_id)` so a second authenticated connection (`h_id_2`) from the same trusted device can never cancel, complete, replace, or inject data into an existing transfer on `h_id_1`. Duplicate `TransferId`s within the same authenticated session are rejected with `ErrorCode::DuplicateTransferId` without overwriting existing state.
- **Stream admission bounds (`INV-PERF-03`):** Both established connections AND pre-offer streams (streams awaiting stream-kind or `TransferOffer` decode) are bounded by global/per-peer admission permits so a single QUIC connection cannot exhaust tasks or memory via stream flooding.

### 5.2 Deterministic Offer Commitment & Wire Messages
Every `TransferOffer` is deterministically committed to the active authenticated session `H_id` using Core Deterministic Encoding (RFC 8949 §4.2):

```text
offer_commitment = BLAKE3_derive_key(
    "dropsite-v1-transfer-offer",
    cde_cbor(H_id, TransferOffer)
)
```

`offer_commitment` is carried and verified in constant time (`ct_eq`) in both `TransferReady` and `TransferComplete`, binding root commitment and durable completion to the exact authenticated session and accepted offer metadata (`version`, `transfer_id`, `file_name`, `total_bytes`, `chunk_group_log`).

Control frames on `STREAM_KIND_TRANSFER_CONTROL` (`0x04`):
1. **`Offer(TransferOffer)` (Sender → Receiver):** `{ version: 1, transfer_id: [u8; 16], file_name: String, total_bytes: u64, chunk_group_log: 4 }`. Sender pins the local source handle safely (`O_NOFOLLOW` / `O_NONBLOCK` on Unix; `FILE_FLAG_OPEN_REPARSE_POINT` on Windows) *before* sending `Offer`, deferring full-file hashing until receiver acceptance.
2. **`Accept(TransferAccept)` (Receiver → Sender):** `{ transfer_id }`. Sent **only** after explicit local user consent and reservation of active-transfer + staging-space budgets.
3. **`Reject(TransferReject)` (Receiver → Sender):** `{ transfer_id, reason }`. Reasons: `UserDeclined`, `NotTrusted`, `InvalidOffer`, `InsufficientStorage`, `ResourceLimit`, `UnsupportedCapability`, `TimedOut`, `DuplicateTransferId`.
4. **`PrepareProgress(TransferPrepareProgress)` (Sender → Receiver, optional):** `{ transfer_id, hashed_bytes }`. Purely a **liveness mechanism** against stalled peers during large-file Bao preparation (not proof of hashing). Must be rate-limited by the receiver (max `1/s`, burst `2`), strictly increasing (`hashed_bytes > prev`, advancing by `>= 16 KiB` or reaching `total_bytes`), and `<= total_bytes`.
5. **`Ready(TransferReady)` (Sender → Receiver):** `{ transfer_id, offer_commitment, bao_root: [u8; 32], total_bytes }`. Commits the exact BLAKE3/Bao root hash after safe source verification and disk-backed outboard generation. `total_bytes` must match `Offer.total_bytes`.
6. **`Start(TransferStart)` (Receiver → Sender):** `{ transfer_id }`. Sent only after Receiver validates `Ready`, creates the confined exclusive staging file (`create_new`), and registers the `(peer_device_id, h_id, transfer_id)` data-stream rendezvous.
7. **`Cancel(TransferCancel)` (Either → Other):** `{ transfer_id, reason }`. Reasons: `UserCancelled`, `SourceMutated`, `IntegrityFailed`, `StorageError`, `TimedOut`, `ResourceLimit`, `ProtocolError`, `TrustRevoked`.
8. **`Complete(TransferComplete)` (Receiver → Sender):** `{ transfer_id, offer_commitment, final_bytes, bao_root, durability }`. **Application-level durable completion confirmation** (distinct from QUIC stream ACK): sent **only after** verified receipt of exact `total_bytes`, clean EOF, durable payload flush, atomic no-clobber rename, platform-supported directory metadata synchronization, and completion record persistence. `durability` (`CompletionDurability`) explicitly communicates the OS-backed commit level achieved by the receiver so the sender never silently equates weaker platform semantics with full directory sync (`INV-FS-03`):
   - `FullDirectoryAndFileSync`: payload flushed AND parent directories synchronously flushed with full host barrier semantics (Linux `fsync(dir_fd)`, macOS `F_FULLFSYNC`).
   - `DirectoryAndFileSyncedWithoutFullBarrier` *(wire-permitted on negotiated `PROTOCOL_VERSION_V2+` only)*: payload AND parent directories flushed via POSIX `fsync` on volumes where stronger barrier calls (`F_FULLFSYNC`) are unsupported (`ENOTSUP`/`EINVAL`). On `PROTOCOL_VERSION_V1` (M1.2) sessions, receivers retain this classification locally and conservatively transmit `FileFlushedDirectorySyncUnavailable` on the wire so M1.2 senders never encounter an unrecognized enum variant.
   - `FileFlushedDirectorySyncUnavailable`: payload flushed pre-rename, atomic rename executed with write-through, and renamed file handle flushed post-rename (`FlushFileBuffers`), while unprivileged OS APIs (Windows/NTFS) do not guarantee parent directory index persistence across sudden power loss.
9. **`Error(TransferErrorFrame)` (Either → Other):** `{ transfer_id: Option<TransferId>, code: ErrorCode, detail: String (<= 256 UTF-8 bytes, redacted) }`.

Data stream header on `STREAM_KIND_TRANSFER_DATA` (`0x05`, Sender → Receiver):
- `[STREAM_KIND_TRANSFER_DATA (1 byte)][u32 BE len][cde_cbor(TransferDataHeader { version: 1, transfer_id })][raw bao-tree 0.17 stream][QUIC FIN]`.
- Any unsolicited data stream whose `(peer_device_id, h_id, transfer_id)` does not match an active `Streaming` rendezvous is immediately stopped without reading payload bytes.

### 5.3 Legal State Transitions, Commit Boundary & Trust Revocation
- **Receiver FSM:**
  `AwaitingOffer ──(Offer)──► AwaitingConsent ──(local Accept)──► AwaitingReady ──(Ready)──► AwaitingStart ──(local Start)──► Streaming ──(verified EOF)──► Finalizing ──(durable commit)──► Completed`
  - `PrepareProgress` is permitted only in `AwaitingReady`.
  - `Reject` exits `AwaitingConsent → Rejected`. `Cancel` / `Error` exits any non-terminal state (subject to the commit boundary below).
- **Sender FSM:**
  `AwaitingConsent ──(Accept)──► AwaitingReady ──(local Ready)──► AwaitingStart ──(Start)──► Streaming ──(data FIN)──► Finalizing ──(verified Complete)──► Completed`
- **Finalization commit boundary & durability distinction:**
  - **Pre-commit (before atomic no-clobber rename):** Cancellation or error aborts cleanly, deletes staged artifacts via pinned directory handles, and transitions to `Cancelled` / `Failed`.
  - **Post-commit (atomic no-clobber rename succeeded):** The destination file exists and MUST NEVER be deleted or falsely reported as `Cancelled`.
    - Any failure occurring *after* atomic rename succeeds (post-rename identity verification failure, post-rename file/directory sync failure, or completion-record persistence failure) MUST preserve the committed file and recovery record, withhold `TransferComplete`, and surface `FinalizedDurabilityUncertain`.
    - When finalization completes within the host OS's durability model, `TransferComplete.durability` carries the exact `CompletionDurability` achieved (`FullDirectoryAndFileSync` vs `FileFlushedDirectorySyncUnavailable`) to both sender and receiver state (`CoreSnapshot`) and CLI output.
    - If durable finalization succeeds on the receiver but the link drops or times out before the sender receives verified `TransferComplete`, the sender transitions to **`CompletionUncertain`** (never falsely claiming `Completed` or `Cancelled`).
- **Trust revocation:** Revoking a peer's `DeviceId` immediately terminates all pending and active transfers for that peer (`TransferCancelReason::TrustRevoked`), subject to the post-commit boundary above.

### 5.4 Default Phase Timeouts (Configurable in `dropsite-core`)
- **Outbound connect:** `10s`
- **Identity handshake (inbound & outbound):** `15s`
- **Stream setup (`open_bi`, `open_uni`, stream-kind read, control ping):** `10s`
- **Transfer offer read:** `10s`
- **Receiver consent prompt:** `120s`
- **Preparation idle (reset on valid `PrepareProgress`):** `30s`
- **Streaming I/O idle:** `30s`
- **Finalization completion acknowledgment wait (sender):** `60s`

### 5.5 Explicitly Deferred Beyond M1.2
- **M1.3 (Folder Transfers):** Specified in §6 below.
- **M1.4 (Interrupted Transfer Resume):** Batched durable chunk checkpoints (`INV-FS-03`) and partial `ChunkRanges` negotiation.

## 6. Folder Transfer Control & Streaming Protocol (M1.3 Specification)

Folder transfers extend M1.2 with metadata-first offers, authenticated post-consent canonical manifests, whole-tree `INV-FS-01` validation, lazy per-file `bao-tree 0.17` verified streaming, and atomic no-clobber whole-directory publication (`INV-FS-02`–`INV-FS-05`).

### 6.1 Capability Gating & Stream Topology
- **Capability:** `"dropsite.folder-transfer.v1"` exchanged via `ExtCapabilitiesV2` on `PROTOCOL_VERSION_V2+`. Both peers MUST support the capability before opening or admitting folder streams. Builds without complete folder transfer functionality MUST NOT advertise `"dropsite.folder-transfer.v1"`.
- **Stream kinds:**
  - `STREAM_KIND_FOLDER_CONTROL = 0x06` (bidirectional): length-prefixed canonical CBOR `FolderMessage` frames (`<= 64 KiB`, during-decode recursion limit `8`, exact canonical round-trip verification).
  - `STREAM_KIND_FOLDER_DATA = 0x07` (unidirectional, Sender → Receiver): `FolderDataHeader` (`<= 1 KiB`) followed sequentially in canonical manifest order (`0..file_count`) by `[u32 BE len][FileStreamHeader { entry_index, size, bao_root }][raw bao-tree 0.17 bytes]` terminated by a single QUIC FIN.
- **Session & kind isolation:** Data rendezvous is keyed by `(peer_device_id, H_session, transfer_id, TransferKind)` so folder data streams (`0x07`) can never collide with single-file streams (`0x05`).

### 6.2 Canonical Manifest Format & Commitments
- **Canonical manifest stream:** Length-prefixed canonical CBOR records (`<= 4608` bytes each):
  `ManifestHeader { version: 2, root_name, dir_count, file_count, total_bytes }` → `dir_count` `ManifestDirRecord { path }` (strictly ascending UTF-8) → `file_count` `ManifestFileRecord { path, size }` (strictly ascending UTF-8).
- **Unicode collision policy:** Unicode Standard §3.13 D145 canonical caseless matching (`NFD(toCasefold(NFD(segment)))`) pinned to `Unicode-18.0.0-D145-ICU4X-2.4.0` (`icu_normalizer = "=2.4.0"`, `icu_casemap = "=2.4.0"`), paired with exclusive destination creation (`create_new`) as a mandatory second line of defense.
- **Commitments:**
  - `manifest_hash = BLAKE3_derive_key("dropsite-v1-folder-manifest", canonical_manifest_bytes)`
  - `offer_commitment = BLAKE3_derive_key("dropsite-v1-folder-offer", cde_cbor(H_session, FolderOffer))`
  - `tree_root = BLAKE3_derive_key("dropsite-v1-folder-tree-root", manifest_hash || bao_root_0 || ... || bao_root_{N-1})`

### 6.3 Phase-Aware Liveness, Deadlines & Source Consistency
- **Manifest stream delivery (`FolderManifestChunk`, data-bearing — NOT heartbeat rate-limited):**
  - `FolderManifestChunk`: non-empty (`1..=48 KiB`), sequential `seq`, exact `manifest_bytes` match on `is_last == true`. Governed by QUIC stream flow control, a `30s` chunk inactivity timeout, and a hard overall manifest-phase deadline `clamp(manifest_bytes / 64 KiB/s, 60s, 300s)` (a maximum `16 MiB` manifest = `342` × `48 KiB` chunks fits comfortably within its `256s` deadline).
- **Phase liveness heartbeats (separate monotonic work units, rate-limited `1/s`, burst `2`; hard overall phase deadlines below are initial policy candidates subject to Slice 2/3 storage measurements):**
  - `FolderStageProgress { dirs_created }`: Receiver → Sender during `StagingDirs` (`<= dir_count`, strictly increasing); overall deadline `clamp(dir_count / 100, 60s, 600s)`.
  - `FolderPrepareProgress { entry_index, file_hashed_bytes }`: Sender → Receiver during lazy per-file Bao prep in `Streaming` (strictly lexicographically increasing, `>= 16 KiB` step or file end, forbidden once audit begins).
  - `FolderAuditProgress { entries_audited }`: Sender → Receiver during post-stream full tree audit in `Streaming` (`<= file_count + dir_count`, strictly increasing); overall deadline `clamp(total_entries / 200, 60s, 600s)`.
  - `FolderFinalizeProgress { dirs_synced }`: Receiver → Sender during pre-rename bottom-up directory sync in `Finalizing` (`<= dir_count + 1`, strictly increasing); overall deadline `clamp((dir_count + 1) / 50, 60s, 600s)`.
- **Source consistency guarantee (honest non-snapshot boundary):** DropSite guarantees cryptographically verified transmitted contents, race-resistant handle-relative source access (`INV-FS-05`), and detection of observable metadata and directory-membership changes at scan, per-file transmit, and post-stream audit boundaries. It does not implement OS point-in-time filesystem snapshots.

## 7. Single-file resume negotiation (M1.4)

The v2 extension identifier `dropsite.file-resume.v1` requires bilateral
advertisement. A peer without the extension uses the existing single-file
exchange. Release builds advertise the extension from persistent profiles; an
ephemeral identity never advertises it.

Resume control frames use deterministic CBOR with a version field set to 1.
A frame is bounded to 4096 encoded bytes, eight levels of nesting, and 103
cumulative collection items. The largest schema is a missing-range frame with
seven enclosing items and three items per range. The maximum is 32 intervals.
Intervals are half-open and canonical with 16 KiB alignment except at exact EOF.

Resume frames are carried in the `Resume` variant of `TransferMessage`
on the single-file control stream. The wrapper adds one collection item.
The existing data stream header identifies the fresh attempt ID and is admitted
only for the corresponding authenticated session and device.

After the initial offer and consent, the sender prepares the original Bao
root, persists the sender record, and sends `TransferReady` followed by
`Commit`. The receiver checks the peer identities, file name, size, and root
against the authenticated transcript and creates the locked receiver record
before returning `Committed`. The existing `TransferStart` starts the initial
stream. Both records bind local authorization to the peer's trust generation.

Either peer may decline resume before the bilateral commitment exists when
its resume retention limit (8 per profile, 2 per peer, counting dormant and
live resumable transfers) is reached. A sender that cannot persist its record
sends `Decline` in place of `Commit`. A receiver that cannot admit the
commitment persists nothing and replies `Declined { id }` in place of
`Committed`; the sender then removes its record before `TransferStart`. Both
peers continue the ordinary single-file exchange and report the fallback.
`Decline` and `Declined` are invalid after `Committed` and in a retry, so a
committed transfer or an explicit retry is never downgraded, and no retained
transfer is evicted to make room. General budget and storage failures still
reject the transfer.

The receiver checkpoints authenticated progress when 4 MiB is pending or when
the oldest unpersisted authenticated leaf is two seconds old, whichever comes
first. A checkpoint always contains authenticated payload. The age is a
wall-clock deadline, so authenticated data pending when a stream stalls is
persisted at the deadline rather than when the next leaf arrives.

On a fresh authenticated session the original sender opens a control stream
with `Retry` as its first message. The receiver looks up the durable ID and
checks the original participants, trust generation, expiry, and ownership
before returning `Missing`. It derives the ranges from local Bao proof
verification. The session-bound commitment covers the original record, the
fresh attempt ID, and exact ranges. The sender reconstructs its outboard and
requires the original size and root. It validates `Missing` and echoes the
same binding in `Start`. The data stream carries Bao proofs and payload for
only those ranges. An empty range set requires independently verified
receiver contents.

Either user may select Retry, but only the original sender initiates the
retry handshake. A receiver that selects Retry opens a fresh authenticated
session to the original sender and sends `Intent { id, ticket }` as the first
`Resume` frame on a single-file control stream. The ticket is the receiver's
own connection ticket, at most 2048 bytes. The sender checks that its durable
record names the authenticated peer as receiver, is within its eligibility
period, and matches the receiver's current trust generation. It then replies
`IntentAccepted { id }` and starts its ordinary retry against the ticket, which
authenticates the receiver again. An intent authorizes nothing by itself.
Concurrent intents and local requests for one durable ID coalesce into a single
sender attempt. `Intent` and `IntentAccepted` are never valid inside an initial
or retry negotiation.

Both peers bind the transfer to the peer's trust generation when they admit a
resume-negotiated offer, and record that same generation in their durable
commitments. Retry admission, activation, streaming, and the final
publication check require that exact generation. A revoked and re-paired
device has a different generation and cannot resume the earlier transfer.

The retry uses the existing cancellation, error, and completion frame shapes.
For a retry, the `TransferComplete.offer_commitment` field contains the retry
binding. Completion still requires verified contents and durable publication.
A sender that transmitted FIN without receiving verified completion reports
completion uncertainty.

## 8. Folder resume negotiation (M1.4 Slice 2)

Both peers must advertise `dropsite.folder-resume.v1` as well as the ordinary
folder capability. Advertisement requires a persistent profile and enabled
folder transfers. A peer that lacks the capability uses the ordinary folder
exchange.

After folder consent and Start, the sender persists a commitment containing
the original offer, the sender and receiver device IDs, a durable resume ID,
and the tree root. The sender sends `Prepare`. The receiver reserves capacity
before replying `CatalogReady`. The sender sends contiguous, ordered chunks of
32-byte Bao file roots in manifest file order, with at most 48 KiB of roots per
chunk. The receiver verifies the catalog against the committed tree root and
durably persists the catalog and its eligibility record before replying
`Committed`. That reply binds the original commitment, the authenticated
session, and the current attempt. Resumable payload starts after that reply.
A precommit decline allows ordinary streaming. A committed transfer or explicit
retry never falls back to ordinary streaming.

Only the original sender opens a retry attempt. The receiver can request it
by sending `Intent` with its own ticket on a fresh authenticated session. The
intent does not replace verification of the sender's durable record or mutual
authentication on the subsequent retry connection. The sender sends
`Reconcile` using a new attempt ID. The receiver requires its own eligible
record, exact participants and a matching session binding before returning
`Committed`. Both sides require their persisted peer trust generation to remain
current. The receiver checks the generation again under the persistent trust
lock at every publication rename.

The receiver independently rehashes completed retained files. For missing
bytes it requests Bao ranges from the authenticated local checkpoint, with
the pending checkpoint file first and other requested files in manifest
order. Each file gets at most 32 canonical ranges. The existing bounded range
algorithm may retransmit verified bytes to stay within that limit. The sender
responds one file at a time on the retry data stream. Each Bao segment uses
four-byte big-endian block lengths, with up to 256 KiB per block and a zero
length terminating the segment. After `RepairsDone` the data stream must end
with FIN. Empty files and directories are included in the exact committed tree.

The selected repair sequence is bound incrementally rather than committed in
advance: reconciliation checks the durable commitment against the session and
attempt before repair, and every request and the end marker travel in order on
that same authenticated QUIC control stream. The receiver cannot substitute a
request from another attempt; the sender also checks the resume ID, file index,
range bounds, and duplicate or out-of-order files. QUIC protects the bytes and
ordering against network modification and cross-session replay. This does not
commit the receiver to its future choices before the first payload is sent, nor
prove that a valid range is needed; it assumes an authenticated peer may choose
valid ranges for its own transfer. Bao verification and the committed tree
still govern the data accepted for publication. See [RFC 9001, section 2.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-2.1).

Reopening the source requires a matching confined persistent identity for
the tree as well as the committed contents. If the platform and filesystem
cannot provide adequate identity evidence, initial resumability is declined
and an existing record cannot be retried. A durable finalization journal takes
precedence over resume metadata. Loss of a completion reply after FIN can
leave the sender uncertain. A receiver that has renamed the staged tree
cannot offer its stage as a retry or publish that transfer again.

Persistent folder-source identity currently requires Linux ext4 with a
nonzero filesystem UUID and generation-bearing file handles, Windows NTFS
with a volume serial and supported file IDs, or local macOS APFS with a
volume UUID and persistent inode evidence. Other filesystems, or supported
filesystems that cannot provide the required evidence, decline initial
resumability and use the ordinary folder exchange. An already committed
retry fails closed instead of silently restarting as an ordinary transfer.
Native NTFS and APFS verification remains a release acceptance requirement.
