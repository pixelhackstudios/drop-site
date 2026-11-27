# DropSite — M1.1 Implementation Scope (For Review & Authorization)

**Goal:** Two real DropSite instances discover one another on a LAN (or connect via Connection Ticket), establish an authenticated encrypted connection with cryptographic proof-of-possession, and pair securely—driven through a headless `dropsite-core` engine and `apps/cli`.

**Explicitly Out of Scope for M1.1:** File or folder transfers (M1.2–M1.3), transfer resume (M1.4), Iced/Slint desktop GUI (M1.5), and community servers / relays / E2EE messaging (M2+).

---

## 1. Production Workspace & Crate Scope (M1.1)

Create the root Cargo workspace (`Cargo.toml`, excluding `spikes/`) with strictly the crates required for M1.1 (zero empty placeholder crates for M2+):

| Crate / App | M1.1 Scope | Enforcement |
| :--- | :--- | :--- |
| `crates/dropsite-identity` | `UserId`, `DeviceId`, `DeviceCertificate` (Ed25519), deterministic CBOR signing bytes, `SecretBytes` (zeroized + redacted `Debug`), trust store (`DeviceId`-specific in M1), OS secret-storage trait + Linux Secret Service / encrypted Argon2id+AEAD fallback / explicit `--ephemeral` test mode. | `#![forbid(unsafe_code)]`, zero net/async/GUI deps |
| `crates/dropsite-protocol` | Versioned length-prefixed CBOR framing (strict pre-alloc size/depth bounds), RFC 8949 §4.2 deterministic encoding validator, `IdentityHello`, `IdentityProof`, `PairCommit`, `PairChallenge`, `PairReveal`, `PairDecision`, `ErrorCode::NotTrusted`, SAS derivation & rejection sampling. | `#![forbid(unsafe_code)]`, pure data + codecs, property/fuzz tests |
| `crates/dropsite-transport` | `TransportEndpoint`, `PeerConnection`, `TransportPrincipal`, `export_keying_material`, `ConnectionTicket`, `PeerDiscovery` trait + `IrohTransport` adapter (`presets::Minimal` + `RelayMode::Disabled` + `PortmapperConfig::Disabled` + `iroh-mdns-address-lookup`), explicit interface policy & bounded discovery table. | No `iroh::*` types in public API; zero GUI deps |
| `crates/dropsite-core` | Authoritative runtime engine (`CoreCommand`, `CommandResult`, `CoreSnapshot`, sequenced `CoreEvent` with lag resync), `IdentityHandshake` orchestration, commit-then-reveal SAS pairing state machine, global + per-peer pairing rate limits, asymmetric commit recovery, structured `tracing` with redaction. | `#![forbid(unsafe_code)]`, zero GUI deps |
| `apps/cli` | Headless runner driving `dropsite-core` (`init`, `whoami`, `ticket`, `discover`, `pair`, `trust list/revoke`, `status`) + automated two-process integration test harness. | Zero business logic bypassing `dropsite-core` |

*(Note: `crates/dropsite-transfers` and `apps/desktop` are added when M1.2 and M1.5 are authorized, preserving the approved 5-crate + 2-app architecture in `MODULARITY.md` without premature empty shells.)*

## 2. M1.1 Acceptance Criteria (All Verified Automatically Before M1.2)

1. **Automated Architecture & Governance:** `scripts/check_repo.py` verifies the root production Cargo DAG across `--all-features`, zero GUI crate leakage in core/lower crates, zero dependency on `spikes/`, all source files ≤ 300 lines, and 100% commercially compatible licenses.
2. **Persistent Cryptographic Identity & Secret Storage:** First run generates and persists `UserId`, `DeviceId`, and signed `DeviceCertificate`; restart reloads identical identity without plaintext fallback (`INV-SEC-05`).
3. **LAN Discovery & Connection Tickets:** Two local processes discover each other via mDNS (bounded peer table) AND can connect directly via Connection Ticket when discovery is disabled.
4. **Proof-of-Possession Handshake (`INV-SEC-02`, `INV-NET-04`):** Legitimate peers verify `DeviceCertificate` + TLS-exporter-bound `IdentityProof` (1-RTT only); hostile test presenting a stolen `DeviceCertificate` or tampered transcript is rejected immediately.
5. **Commit-Then-Reveal SAS Pairing (`PROTOCOL.md` §4):** Two instances complete `PairCommit` → `PairChallenge` → `PairReveal` → matching 6-digit SAS → `PairDecision::Accept` and persist device-specific trust; hostile tests verify commitment mismatch abort, simultaneous-initiation tie-breaking, global + per-peer rate limiting, timeout, explicit unpair/revoke, and asymmetric commit recovery (`ErrorCode::NotTrusted` -> re-pair).
6. **Authoritative Core Contract (`INV-STATE-01`):** Automated tests verify `CoreCommand` / `CommandResult` / `CoreSnapshot` and event-lag resync without silent loss of pairing/trust/error transitions.
7. **LAN Independence & Redaction (`INV-NET-01`, `INV-NET-02`, `INV-OBS-01`):** Dual offline + process-attributed egress verification on Linux (with unsupported platforms explicitly labeled unverified), plus log-capture test asserting zero private keys, TLS exporter bytes, or SAS codes appear in `tracing` output.
8. **Cross-Platform CI:** GitHub Actions runs tests and `clippy -D warnings` on `ubuntu-latest`, `macos-latest`, and `windows-latest`, with an explicit platform coverage table noting any OS-specific exclusions.
