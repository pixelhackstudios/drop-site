# ADR-0002: Portable UserId, Per-Device DeviceId, Pairing & Secret Storage

- **Status:** Proposed (Pending Phase 0 Cryptographic Pairing Review & Secret-Storage Evaluation)
- **Date:** 2026-11-27

## Context

Users own multiple devices (desktop, laptop) and need a portable identity without a mandatory central account server. At the same time, M1 must stay simple to set up while preventing device impersonation, certificate replay, and coffee-shop MITM attacks.

## Decision (Proposed)

1. **Two-tier identity model:** Separate root `UserId` (Ed25519) from per-device `DeviceId` (Ed25519) linked by a signed `DeviceCertificate`. Document explicitly that `UserId` proves key control, not real-world human identity.
2. **Minimal M1 lifecycle:** Auto-generate and persist `UserId`, first `DeviceId`, and initial `DeviceCertificate` on first launch. Defer multi-device linking, recovery-phrase UX, certificate renewal, and revocation distribution to M2+.
3. **Device-specific trust in M1:** Trusting one `DeviceId` does not auto-trust other devices under the same `UserId`. Pair-first authorization remains separate from per-transfer user consent.
4. **Cryptographic transport binding:** Require `IdentityHandshake` proof-of-possession signing a canonical role-bound transcript that includes RFC 5705 `export_keying_material` from the active QUIC/TLS 1.3 connection (`INV-SEC-02`). Prohibit 0-RTT application data for pairing, trust mutations, and transfer authorization (`INV-NET-04`).
5. **SAS pairing review requirement:** Keep the SAS construction `Proposed` until Phase 0 validates commitment-based resistance to active handshake manipulation (e.g., Vaudenay/ZRTP-style nonce commitment) and identity-rotation brute force (global + per-peer limits), plus asymmetric commit recovery.
6. **OS secret storage:** Persist private keys in OS secret storage (Linux Secret Service, macOS Keychain, Windows Credential Manager) with a non-plaintext encrypted fallback (Argon2id + AEAD) or explicit `--ephemeral` test mode when no keyring exists.

## Phase 0 Findings & Remaining Verification Items

- **TLS Exporter Binding Verified (`spike-transport-streaming`):** `iroh 1.5.0` `Connection::export_keying_material` produced identical session-bound material on both endpoints; `test_iroh_lan_offline_handshake_egress_and_stolen_cert_rejection` proved legitimate `DeviceCertificate` + `DeviceId` proof-of-possession succeeds while a stolen `DeviceCertificate` presented over an attacker's connection is rejected.
- **SAS Commitment Requirement Identified:** Literature review (Vaudenay / ZRTP RFC 6189) confirms a commit-then-reveal exchange is required prior to SAS derivation so an active MITM is bounded to a single blind guess (`1 / 10^6` for 6 digits), paired with global + per-peer attempt limits against `DeviceId` rotation. Kept `Proposed` until formal review of the updated `PROTOCOL.md` §4 state machine.
- **OS Secret Storage Assessment:** `keyring 4.2.0` (`keyring-core 1.1.0`) and `oo7 0.6.0` (MIT/Apache-2.0) are the leading Rust candidates for Linux Secret Service / macOS Keychain / Windows Credential Manager; runtime verification on headless Linux, Windows, and macOS remains required in M1.1.
