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

## Measured Evidence (Phase 0 Spike A — `iroh 1.5.0`, Native Host `logos` + CI `ef1c31c`)

- **Critical Discovery (`PortmapperConfig`):** Source inspection of `iroh 1.5.0` revealed that both `Builder::empty()` and `presets::Minimal` default to `PortmapperConfig::Enabled {}` (UPnP/PCP/NAT-PMP SSDP multicast probing). Production LAN-only endpoints **must** explicitly set `presets::Minimal` + `.relay_mode(RelayMode::Disabled)` + `.portmapper_config(PortmapperConfig::Disabled)` + explicit `iroh-mdns-address-lookup 0.6.1`.
- **Offline & Live-Host Verification:** Two endpoints bound, connected via `ConnectionTicket`, completed `IdentityHandshake` proof-of-possession with matching `export_keying_material`, and transferred 256 MiB payloads cleanly both offline and on live internet-connected host `logos` (`exit 0`, CI green on Linux/macOS/Windows).
- **Process-Attributed Egress Verification (`egress.rs`):** Upgraded to continuous 20 ms lifecycle `EgressMonitor` returning explicit `EgressObservation`:
  - Linux (`logos` + `ubuntu-latest`): verified `LinuxSocketSnapshot { external_remotes: [] }` with sibling-process isolation regression tests. *Explicit limitation:* socket snapshots cannot catch unconnected single-shot UDP datagrams between ticks; comprehensive packet attribution requires eBPF, per-process firewall/cgroup tagging, or isolated network namespaces.
  - macOS & Windows: explicitly reports `EgressObservation::Unsupported` (`is_verified_clean() == false`) rather than silently claiming verified zero egress.
- **Licensing & Dependencies:** 100% of transitive crates passed `scripts/check_repo.py` commercial license verification (0 warnings, 0 errors).
- **Recommendation:** Adopt **Iroh 1.5.0** behind `dropsite-transport` for M1.1, retaining Quinn + `mdns-sd` as a documented fallback if physical two-machine LAN / firewall testing reveals regressions. Remains `Proposed` until M1.1 review sign-off.
