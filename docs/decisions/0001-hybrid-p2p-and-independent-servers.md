# ADR-0001: Hybrid P2P and Independently Hosted Server Architecture

- **Status:** Accepted
- **Date:** 2026-11-27

## Context

DropSite aims to restore genuine human communication and independent communities (inspired by Hotline Connect, MSN Messenger/Chat, Telegram, and Signal) starting with reliable, zero-config LAN file transfers (M1) and expanding into persistent communities, message boards, shared libraries, private messaging, and real-time communication.

Pure P2P architectures struggle with offline delivery, persistent community administration, and moderation. Pure centralized platforms force PIXELHACK Studios to fund unbounded storage and bandwidth while undermining user sovereignty.

## Decision

DropSite uses a **hybrid peer-to-peer and independently hosted client/server architecture**:

1. **Direct P2P** handles LAN file transfers, direct internet transfers where reachable, and appropriate real-time 1:1 communication.
2. **Independently hosted community servers** (M2+) handle persistent chat rooms, message boards, shared file libraries, membership, and server-side authorization/moderation.
3. **Zero mandatory cloud / blockchain / Docker:** Two computers on a LAN must discover, pair, and transfer files without any internet service or PIXELHACK infrastructure (`INV-NET-01`, `INV-NET-02`).
4. **Optional member-scoped relays (M2+ future capability):** Independently hosted community servers may optionally relay NAT-blocked member traffic only when explicitly **opt-in, authenticated, quota-controlled, and independently configurable**.
5. **Five-crate M1 workspace + CLI + desktop:** Start with `identity`, `protocol`, `transport`, `transfers`, and `core` plus `apps/cli` and `apps/desktop`; defer server/community/E2EE crates until M2+.

## Consequences

- Keeps PIXELHACK out of subsidizing global file/chat hosting.
- Forces strict transport/application decoupling from M1 so the same core libraries serve both desktop clients and future headless servers.
- Future private messaging E2EE (candidates: OpenMLS, Signal-style) and real-time media remain deferred to dedicated protocol evaluations rather than assuming file-transfer transport fits all workloads.
