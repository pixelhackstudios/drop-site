# M1.4 resume contract spike

Production implementation remains subject to review of this spike. This package
uses the existing spike workspace, the production Bao version and 16 KiB groups.
It uses synthetic inputs in a disposable directory. See [measured results](RESULTS.md).

## Contract clarifications

- **Eligibility.** Consent authorizes preparation. After preparation, the sender
  durably records the exact commitment and sends it on the accepted session. The
  receiver persists the matching commitment and acceptance before acknowledging
  it. Each retry verifies matching durable records over a newly authenticated
  session. A sender-only or receiver-only record cannot start payload. Expire or
  discard orphan records under the retention policy. Interruption before both
  records exist requires fresh offer and consent. If both records exist and the
  acknowledgment was lost, authenticated reconciliation of those records can
  start an attempt. No payload is allowed before that acknowledgment or
  reconciliation.
- **Interruption classification.** Disconnect, crash, and ordinary application
  shutdown may retain a valid checkpoint. Transport inactivity may retain it when
  the transport phase identifies an interruption and the attempt has no integrity,
  protocol, or publication ambiguity. Storage exhaustion may retain the previous
  durable checkpoint when that record is intact and still charged. Retry requires
  a fresh space check. Explicit cancellation, discard, expiry, trust revocation,
  source mutation, and protocol violations end eligibility. Live Bao integrity
  failure ends eligibility. Recovery-time corruption may be repaired by excluding
  failed ranges, provided the original commitment and eligibility still validate.
  Finalization uncertainty uses existing recovery semantics.
- **Retry arbitration.** The original sender is the sole initiator of the retry
  handshake, regardless of device ID ordering. Either user can select Retry. A
  receiver selection signals retry intent to the original sender on an
  authenticated connection. Duplicate intents coalesce at the sender. The receiver
  admits one freshly authenticated wire attempt under the durable ID and staging
  lock, with cleanup of the preceding attempt complete. Sessions are never
  promoted by data frames. Stale data cannot reach the active staging writer.

## Local commands

Run from the repository root.

```sh
cargo test --locked --offline --manifest-path spikes/Cargo.toml -p spike-transfer-resume
cargo clippy --locked --offline --manifest-path spikes/Cargo.toml -p spike-transfer-resume --all-targets -- -D warnings
cargo run --locked --offline --release --manifest-path spikes/Cargo.toml -p spike-transfer-resume -- bench
cargo test --locked --offline --release --manifest-path spikes/Cargo.toml -p spike-transfer-resume --test fragmentation -- --nocapture
```
