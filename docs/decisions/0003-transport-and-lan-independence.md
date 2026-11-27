# ADR-0003: Transport Candidate Selection (Iroh vs. Quinn) & LAN Independence

- **Status:** Proposed (Pending Phase 0 Spike A Evidence)
- **Date:** 2026-11-27

## Context

DropSite requires encrypted, multiplexed QUIC peer connections that work completely offline on a LAN in M1 and can scale cleanly to internet NAT traversal and independently hosted servers in M2+, without leaking transport-library types into upper layers.

## Candidates

1. **Iroh 1.5+ (Primary Candidate):** Semver-stable QUIC transport (`noq`), `Builder::empty()` offline-first baseline, modular local mDNS discovery, `Connection::export_keying_material`, built-in NAT traversal/relay seam for M2+.
2. **Quinn + `mdns-sd` (Fallback Candidate):** Pure QUIC RFC implementation with zero external defaults; requires building NAT traversal/relay machinery later if chosen.
3. **rust-libp2p (Deferred Reference):** Comprehensive multi-transport framework, deferred due to dependency/boilerplate overhead unless multi-transport mesh needs arise.

## Decision (Proposed)

- Evaluate **Iroh 1.5+** first in `spikes/transport-streaming`, starting strictly from `iroh::endpoint::Builder::empty()` with relays and public lookups disabled and only local discovery explicitly enabled.
- Enforce an explicit interface policy: virtual/VPN/container interfaces are excluded from automatic multicast discovery by default.
- Support **Connection Tickets** (endpoint identity + direct address hints) as the primary manual fallback when multicast/mDNS fails, with honest diagnostics acknowledging that manual addressing cannot bypass AP isolation, firewalls, or missing routes.
- Isolate all transport types behind `dropsite-transport`.

## Phase 0 Verification Criteria

- Dual LAN tests pass: (1) isolated network namespace (internet unavailable) and (2) internet-available monitored run proving zero unauthorized outbound connections/DNS across full lifecycle.
- `Connection::export_keying_material` produces matching session-bound keys on both endpoints.
- Dependency/license audit passes `deny.toml`.
- *Pivot trigger:* If Iroh exhibits hidden egress, excessive resource/dependency cost, or unacceptable LAN/firewall behavior, evaluate Quinn + `mdns-sd`.

## Measured Evidence (Phase 0 Spike A — `iroh 1.5.0`)

- **Critical Discovery (`PortmapperConfig`):** Source inspection of `iroh 1.5.0` revealed that both `Builder::empty()` and `presets::Minimal` default to `PortmapperConfig::Enabled {}` (UPnP/PCP/NAT-PMP SSDP multicast probing, which can raise macOS firewall dialogs). Production LAN-only endpoints **must** explicitly set:
  - `Endpoint::builder(presets::Minimal)` (crypto provider only; no n0 relays, no Pkarr/DNS)
  - `.relay_mode(RelayMode::Disabled)`
  - `.portmapper_config(PortmapperConfig::Disabled)`
  - Explicit `iroh-mdns-address-lookup 0.6.1` attached only when local discovery is enabled.
- **Offline Test (Verified in isolated sandbox with zero internet):** Two endpoints bound, connected via `ConnectionTicket`, completed `IdentityHandshake` proof-of-possession with matching `export_keying_material` SAS, and transferred 256 MiB payloads cleanly (`exit 0`).
- **Monitored Egress Check (Linux `/proc/self/net/*`):** Reported `unauthorized_external_remotes: []` across startup, mDNS init, handshake, transfer, and shutdown. *Limitation:* Because the agent sandbox enforces OS-level egress blocking, an additional internet-available host `tcpdump` check is documented in `docs/phase0_evidence_report.md` for user verification.
- **Licensing & Dependencies:** `spike-transport-streaming` resolved 437 transitive crates (including `iroh-blobs` for comparison); 100% passed `scripts/check_repo.py` commercial license verification (0 warnings, 0 errors).
- **Recommendation:** Recommend **Iroh 1.5.0** (with `presets::Minimal` + `RelayMode::Disabled` + `PortmapperConfig::Disabled` behind `dropsite-transport`), keeping Quinn + `mdns-sd` as a clean fallback if host-network `tcpdump` or Windows/macOS firewall testing surfaces regressions. Remains `Proposed` pending Phase 0 review gate.
