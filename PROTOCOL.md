# DropSite — Wire Protocol Specification (v1 — Proposed)

> [!NOTE]
> **Status: Proposed (Phase 0 Draft).**
> Wire framing, cryptographic pairing details, and verified streaming integration remain `Proposed` until validated by Phase 0 spikes and cryptographic review prior to Phase 1.

## 1. Transport Layer Contract

- **ALPN:** `/dropsite/1`
- **Transport Properties Required:** Reliable, ordered, multiplexed bidirectional/unidirectional encrypted streams (QUIC / TLS 1.3), authenticated `TransportPrincipal`, and RFC 5705 `export_keying_material(label, context)`.
- **0-RTT Prohibition (`INV-NET-04`):** Pairing confirmation, trust mutations, and transfer authorization must **never** be sent or processed in QUIC 0-RTT data.

## 2. Framing & Serialization (Proposed: Versioned Deterministic CBOR)

- Control messages on bidirectional streams use explicit length-prefixed frames:
  `[u32 big-endian frame_len][payload_bytes]`
- Hard decode limits enforced **before** allocating payload buffers:
  - Control frame max size (e.g., 64 KiB for handshake/pairing; bounded manifest cap).
  - CBOR nesting depth limit and collection item limit.
- **Serialization:** Explicitly versioned CBOR (RFC 8949). Every structure that is hashed or signed (`DeviceCertificate`, handshake transcript, transfer manifest) uses **Core Deterministic Encoding (RFC 8949 §4.2)**.

## 3. Connection Handshake & Proof of Possession

Every new connection runs `IdentityHandshake` on the initial control stream before any other protocol message is accepted:

1. **Initiator → Responder:** `IdentityHello { role: Initiator, supported_versions, supported_caps, nonce_i: [u8; 32], cert_i: DeviceCertificate }`
2. **Responder → Initiator:** `IdentityHello { role: Responder, supported_versions, supported_caps, nonce_r: [u8; 32], cert_r: DeviceCertificate }`
3. Both peers negotiate `version` and `caps`, extract `tls_exporter = export_keying_material(b"dropsite-v1-identity-bind", &[])`, and compute canonical role-bound transcript hash:
   `H_id = BLAKE3_derive_key("dropsite-v1-id-transcript", cde_cbor(alpn, negotiated_version, initiator_principal, responder_principal, hello_i, hello_r, tls_exporter))`
4. Both peers exchange `IdentityProof { sig: Ed25519::Sign(device_sk, "dropsite-v1-device-pop" || role || H_id) }`.
5. Each peer verifies the remote `DeviceCertificate` signature under its `UserId` and verifies `IdentityProof` under the certified `DeviceId` over `H_id`. Any failure aborts the connection immediately.

## 4. Mutual SAS Pairing Protocol *(Proposed — Pending Cryptographic Review)*

> [!WARNING]
> Do not implement the final pairing construction before the Phase 0 cryptographic review confirms resistance to active handshake manipulation, commitment attacks, and identity-rotation brute force.

### 4.1 Phase 0 Cryptographic Review Findings (Vaudenay / RFC 6189 Commitment Requirement)
- A naive SAS computed directly over exchanged public keys/nonces allows an active MITM to adaptively choose their parameters after observing the victim's message to grind down a 6-digit (≈20-bit) SAS space.
- Following established SAS literature (Pasini & Vaudenay 2006; ZRTP RFC 6189), pairing **must** incorporate a **commit-then-reveal** step before opening nonces/ephemeral inputs:
  1. Initiator sends `PairCommit { commit_hash = BLAKE3_derive_key("dropsite-v1-pair-commit", role_i || nonce_i || cert_i || caps_i) }` before seeing Responder's nonce.
  2. Responder sends `PairRevealR { nonce_r, cert_r, caps_r }`.
  3. Initiator opens `PairRevealI { nonce_i, cert_i, caps_i }`; Responder verifies `commit_hash` strictly before deriving SAS.
  4. Both bind the canonical role-bound transcript `H_id` + `export_keying_material(b"dropsite-v1-pairing-sas", &H_id)` and verify `DeviceId` signatures, limiting any active MITM to a single blind guess (`1 / 10^6` per attempt for 6 digits).
- Combine with **global** and **per-peer** rate limiting & concurrency caps (defending against ephemeral `DeviceId` rotation), hard 120s timeout, deterministic simultaneous-initiation tie-breaker, and zero 0-RTT application data (`INV-NET-04`).
- *Status:* Remains `Proposed` until formal review approves the exact commit-then-reveal state machine before M1.1 freezes the wire format.

### 4.2 Asymmetric Commit State Machine

```text
Idle ──► AwaitingUserConfirm ──► LocalConfirmedAwaitingPeer ──► Paired
               │                            │
               ├──► Rejected                ├──► Rejected (peer declined)
               └──► TimedOut                └──► CommitUncertain (link dropped)
```

If a link drops in `LocalConfirmedAwaitingPeer`, one peer may persist trust while the other does not. On reconnect, an unpaired peer responds to transfer offers with `ErrorCode::NotTrusted` so the paired peer surfaces a deterministic **Re-pair** action rather than silently stalling.

## 5. Transfer Control & Streaming Protocol *(Draft — Pending Spike A)*

1. **Offer:** Sender sends `TransferOffer { transfer_id, manifest_hash, manifest_cbor }` (valid only from a trusted `DeviceId`).
2. **Validation & Consent:** Receiver validates path grammar, collisions, resource budgets, and free disk space, then prompts user for explicit consent (`TransferAccept { accepted_id, resume_state }` or `TransferReject { reason }`).
3. **Verified Streaming:** Data streams via the primitive selected in `ADR-0004` (`iroh-blobs` vs. `bao-tree` vs. custom chunked BLAKE3). Receiver verifies every chunk incrementally and aborts on hash mismatch or declared-byte-count overflow.
4. **Checkpoints & Resume:** Receiver persists batched durable checkpoints (`INV-FS-03`). On reconnect, `TransferResumeRequest` exchanges verified durable ranges; any uncheckpointed ranges are revalidated locally before requesting missing ranges.
5. **Cancellation & Completion:** Either peer may send `TransferCancel`. Receiver finalizes atomically (`INV-FS-02`, `INV-FS-04`) and sends `TransferComplete`.
