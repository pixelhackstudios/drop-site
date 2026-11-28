use std::sync::Arc;

use dropsite_core::{CoreCommand, CoreSnapshot, should_yield_simultaneous_pairing, start_core};
use dropsite_identity::{DeviceId, FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_transport::{InterfacePolicy, LanTransportConfig};
use tokio::sync::broadcast::error::TryRecvError;

#[test]
fn test_simultaneous_initiation_tie_breaker_is_asymmetric_and_deterministic() {
    let smaller = DeviceId::from_ed25519_bytes([0x01; 32]);
    let larger = DeviceId::from_ed25519_bytes([0x02; 32]);
    assert!(!should_yield_simultaneous_pairing(&smaller, &larger));
    assert!(should_yield_simultaneous_pairing(&larger, &smaller));
}

#[tokio::test]
async fn test_core_snapshot_monotonic_and_event_lag_resync() {
    let id = LocalIdentity::generate("lag-node").unwrap();
    let trust = Arc::new(FileTrustStore::ephemeral());
    let cfg = LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    };
    let core = start_core(id, trust.clone(), cfg).await.unwrap();
    let mut rx = core.subscribe();
    let seq0 = core.snapshot().seq;

    // Overflow the 128-slot event broadcast channel by issuing >130 trust-revoke mutations.
    for i in 0..140u8 {
        let dev = DeviceId::from_ed25519_bytes([i; 32]);
        trust
            .trust_device(TrustedDeviceRecord {
                device_id: dev,
                user_id: core.snapshot().user_id,
                device_label: format!("peer-{i}"),
                trusted_at_unix: 1,
            })
            .unwrap();
        let _ = core
            .send(
                u64::from(i) + 1,
                CoreCommand::RevokeTrust { device_id: dev },
            )
            .await;
    }

    // Lagged subscriber MUST observe RecvError::Lagged and recover authoritative state from CoreSnapshot.
    let mut saw_lag = false;
    for _ in 0..200 {
        match rx.try_recv() {
            Err(TryRecvError::Lagged(_)) => {
                saw_lag = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    assert!(
        saw_lag,
        "expected lagged event notification after channel overflow"
    );

    let snap: CoreSnapshot = core.snapshot();
    assert!(snap.seq > seq0 + 100);
    assert!(snap.trusted_devices.is_empty());
    core.shutdown().await;
}
