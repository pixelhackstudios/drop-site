# DropSite — Wire Protocol Specification (v1)

> [!NOTE]
> **Status:** §1–§3 and §4 are ready for M1.1 implementation review. §4 adopts the established Vaudenay / ZRTP (RFC 6189) commit-then-reveal SAS structure; no third-party external cryptographic audit has been performed yet. §5 (Transfers) remains `Draft` until M1.2.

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
- **Serialization:** Explicitly versioned CBOR (RFC 8949). Every structure that is hashed or signed (`DeviceCertificate`, `IdentityHello`, `PairCommit` payload, handshake transcript, transfer manifest) uses **Core Deterministic Encoding (RFC 8949 §4.2)**.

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

## 5. Transfer Control & Streaming Protocol *(Draft — Deferred to M1.2)*

1. **Offer:** Sender sends metadata-first `TransferOffer` (valid only from a trusted `DeviceId`) for near-instant offer display.
2. **Validation & Consent:** Receiver validates path grammar, collisions, resource budgets, and free disk space, then awaits explicit user consent.
3. **Verified Streaming:** `bao-tree 0.17` BLAKE3 16 KiB chunk-group Merkle streaming over slab-buffered DropSite QUIC streams.
4. **Checkpoints & Resume:** Batched durable checkpoints with directory metadata sync (`INV-FS-03`) and post-finalization crash recovery (`INV-FS-04`).
5. **Cancellation & Completion:** Either peer may cancel; receiver finalizes via atomic no-clobber (`INV-FS-02`).
