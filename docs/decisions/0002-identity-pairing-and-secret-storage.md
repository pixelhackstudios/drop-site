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

## Phase 0 Findings & M1.1 Readiness

- **TLS Exporter Binding Verified (`spike-transport-streaming`, CI Linux/macOS/Windows):** `iroh 1.5.0` `Connection::export_keying_material` produced identical session-bound material on both endpoints; stolen `DeviceCertificate` proof-of-possession rejection passed on all three OSes in CI (`ef1c31c`).
- **SAS Commit-Then-Reveal Specification Resolved for M1.1 (`PROTOCOL.md` §4):** Finalized Vaudenay / ZRTP (RFC 6189) commit-then-reveal wire exchange (`PairCommit` → `PairChallenge` → `PairReveal` → unbiased 6-digit SAS rejection sampling → `PairDecision` MAC), global + per-peer limits, 0-RTT prohibition, and asymmetric commit recovery. *(No external third-party cryptographic audit has been performed yet.)*
- **OS Secret Storage (Outstanding before public distribution):** M1.1 implements `EncryptedFileSecretStore` (Argon2id + XChaCha20-Poly1305) plus `--ephemeral` CI mode, and removes `--passphrase` CLI argv exposure in `apps/cli` (requiring `--passphrase-stdin` or `DROPSITE_PASSPHRASE` with no plaintext fallback). Native OS keyring integration (Linux Secret Service, macOS Keychain, Windows Credential Manager) via `keyring`/`oo7` remains **outstanding** and MUST be implemented and natively verified prior to public distribution.
