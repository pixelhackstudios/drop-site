use std::sync::Arc;
use std::time::Duration;

use dropsite_core::wire::{run_identity_handshake, write_stream_kind};
use dropsite_core::{
    CoreCommand, CoreConfig, CoreEvent, InboundSlotAction, PairingRateLimiter, start_core,
    start_core_with_config,
};
use dropsite_identity::{
    DeviceId, FileTrustStore, IdentityError, LocalIdentity, TrustStore, TrustedDeviceRecord,
};
use dropsite_protocol::{HandshakeRole, STREAM_KIND_PAIRING};
use dropsite_transport::{ConnectionTicket, InterfacePolicy, IrohEndpoint, LanTransportConfig};
use tokio::sync::{broadcast, oneshot};

fn loopback_cfg() -> LanTransportConfig {
    LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    }
}

struct FailingTrustStore;

impl TrustStore for FailingTrustStore {
    fn is_trusted(&self, _device_id: &DeviceId) -> Result<bool, IdentityError> {
        Ok(false)
    }

    fn get(&self, _device_id: &DeviceId) -> Result<Option<TrustedDeviceRecord>, IdentityError> {
        Ok(None)
    }

    fn trust_device(&self, _record: TrustedDeviceRecord) -> Result<(), IdentityError> {
        Err(IdentityError::TrustStore(
            "simulated disk-full trust persistence failure".into(),
        ))
    }

    fn revoke_device(&self, _device_id: &DeviceId) -> Result<bool, IdentityError> {
        Ok(false)
    }

    fn list_trusted(&self) -> Result<Vec<TrustedDeviceRecord>, IdentityError> {
        Ok(Vec::new())
    }
}

#[test]
fn test_rate_limiter_simultaneous_collision_tie_break() {
    let low = DeviceId::from_ed25519_bytes([0x01; 32]);
    let high = DeviceId::from_ed25519_bytes([0xFE; 32]);

    // When local_id > remote_id, inbound pairing MUST yield the active outbound slot and signal cancel.
    let mut rl_high = PairingRateLimiter::default();
    let (cancel_tx, mut cancel_rx) = oneshot::channel();
    rl_high
        .try_begin_outbound(low, "out-1".into(), Some(cancel_tx))
        .unwrap();
    let action = rl_high
        .try_begin_inbound(&high, low, "in-1".into())
        .unwrap();
    assert_eq!(action, InboundSlotAction::YieldedOutboundAndProceed);
    assert!(
        cancel_rx.try_recv().is_ok(),
        "yielded outbound must receive cancel signal"
    );
    // Finishing the cancelled outbound session MUST NOT release the replacement inbound slot.
    rl_high.finish_session(&low, "out-1", false);
    assert_eq!(rl_high.active_count(), 1);
    rl_high.finish_session(&low, "in-1", false);
    assert_eq!(rl_high.active_count(), 0);

    // When local_id < remote_id, inbound duplicate MUST be rejected while keeping outbound slot.
    let mut rl_low = PairingRateLimiter::default();
    rl_low
        .try_begin_outbound(high, "out-2".into(), None)
        .unwrap();
    let action = rl_low.try_begin_inbound(&low, high, "in-2".into()).unwrap();
    assert_eq!(action, InboundSlotAction::RejectDuplicateKeepOutbound);
    assert_eq!(rl_low.active_count(), 1);
}

#[tokio::test]
async fn test_asymmetric_local_untrusted_blocks_outbound_ping() {
    let id_a = LocalIdentity::generate("alice").unwrap();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let dev_a = id_a.device_id();
    let user_a = id_a.user_id();

    let trust_a = Arc::new(FileTrustStore::ephemeral());
    let trust_b = Arc::new(FileTrustStore::ephemeral());
    // Bob trusts Alice, but Alice does NOT trust Bob (asymmetric trust in outbound direction).
    trust_b
        .trust_device(TrustedDeviceRecord {
            device_id: dev_a,
            user_id: user_a,
            device_label: "alice".into(),
            trusted_at_unix: 1,
        })
        .unwrap();

    let core_a = start_core(id_a, trust_a, loopback_cfg()).await.unwrap();
    let core_b = start_core(id_b, trust_b, loopback_cfg()).await.unwrap();
    let ticket_b = core_b.snapshot().connection_ticket;

    let res = core_a
        .send(
            1,
            CoreCommand::PingTrustedPeer {
                ticket: ticket_b,
                seq: 99,
            },
        )
        .await;
    assert!(
        !res.accepted,
        "outbound trusted ping MUST fail when remote peer is not locally trusted, got: {}",
        res.message
    );

    core_a.shutdown().await;
    core_b.shutdown().await;
}

async fn accept_pairing_until_done(
    core: dropsite_core::CoreHandle,
    mut rx: broadcast::Receiver<CoreEvent>,
) -> bool {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match rx.recv().await {
                Ok(CoreEvent::PairingPrompt { session_id_hex, .. }) => {
                    let _ = core
                        .send(
                            2,
                            CoreCommand::RespondToPairing {
                                session_id_hex,
                                accept: true,
                            },
                        )
                        .await;
                }
                Ok(CoreEvent::PairingCompleted { .. }) => return true,
                _ => {}
            }
        }
    })
    .await
    .unwrap_or(false)
}

#[tokio::test]
async fn test_simultaneous_pairing_resolves_deterministically_to_mutual_trust() {
    for _ in 0..3 {
        let id_a = LocalIdentity::generate("peer-a").unwrap();
        let id_b = LocalIdentity::generate("peer-b").unwrap();
        let dev_a = id_a.device_id();
        let dev_b = id_b.device_id();
        let trust_a = Arc::new(FileTrustStore::ephemeral());
        let trust_b = Arc::new(FileTrustStore::ephemeral());

        let core_a = start_core(id_a, trust_a.clone(), loopback_cfg())
            .await
            .unwrap();
        let core_b = start_core(id_b, trust_b.clone(), loopback_cfg())
            .await
            .unwrap();
        let ticket_a = core_a.snapshot().connection_ticket;
        let ticket_b = core_b.snapshot().connection_ticket;
        let (ev_a, ev_b) = (core_a.subscribe(), core_b.subscribe());

        let (r1, r2) = tokio::join!(
            core_a.send(1, CoreCommand::PairWithTicket { ticket: ticket_b }),
            core_b.send(1, CoreCommand::PairWithTicket { ticket: ticket_a }),
        );
        assert!(r1.accepted && r2.accepted);

        let (ok_a, ok_b) = tokio::join!(
            accept_pairing_until_done(core_a.clone(), ev_a),
            accept_pairing_until_done(core_b.clone(), ev_b),
        );
        assert!(
            ok_a && ok_b,
            "simultaneous pairing must converge (a={ok_a}, b={ok_b})"
        );
        assert!(trust_a.is_trusted(&dev_b).unwrap());
        assert!(trust_b.is_trusted(&dev_a).unwrap());

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(core_a.active_pairing_count().await, 0);
        assert_eq!(core_b.active_pairing_count().await, 0);
        assert!(core_a.snapshot().pending_pairings.is_empty());
        assert!(core_b.snapshot().pending_pairings.is_empty());

        core_a.shutdown().await;
        core_b.shutdown().await;
    }
}

#[tokio::test]
async fn test_stalled_hostile_pairing_times_out_and_releases_slot() {
    let id_victim = LocalIdentity::generate("victim").unwrap();
    let id_hostile = LocalIdentity::generate("hostile").unwrap();
    let trust_victim = Arc::new(FileTrustStore::ephemeral());

    let core_victim = start_core_with_config(
        id_victim,
        trust_victim.clone(),
        CoreConfig {
            transport: loopback_cfg(),
            pairing_timeout: Duration::from_millis(300),
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut ev_victim = core_victim.subscribe();
    let ticket_victim =
        ConnectionTicket::decode_string(&core_victim.snapshot().connection_ticket).unwrap();

    // Hostile peer completes IdentityHandshake, opens STREAM_KIND_PAIRING, and stalls before PairCommit.
    let hostile_ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let hostile_conn = hostile_ep.connect_ticket(&ticket_victim).await.unwrap();
    let _verified = run_identity_handshake(
        &hostile_conn,
        hostile_ep.local_principal(),
        &id_hostile,
        HandshakeRole::Initiator,
    )
    .await
    .unwrap();
    let (mut send, _recv) = hostile_conn.open_bi().await.unwrap();
    write_stream_kind(&mut send, STREAM_KIND_PAIRING)
        .await
        .unwrap();

    // Victim MUST time out the stalled pairing within ~300ms and emit PairingFailed.
    let timed_out = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(CoreEvent::PairingFailed { reason, .. }) = ev_victim.recv().await {
                return reason;
            }
        }
    })
    .await
    .expect("stalled pairing must time out under overall deadline");
    assert!(
        timed_out.contains("TimedOut"),
        "unexpected failure reason: {timed_out}"
    );

    assert_eq!(
        core_victim.active_pairing_count().await,
        0,
        "slot leaked after stall timeout"
    );
    assert!(core_victim.snapshot().pending_pairings.is_empty());
    hostile_ep.close().await;

    // A subsequent legitimate peer MUST still be able to pair cleanly (slot not wedged).
    let id_legit = LocalIdentity::generate("legit").unwrap();
    let dev_legit = id_legit.device_id();
    let core_legit = start_core(
        id_legit,
        Arc::new(FileTrustStore::ephemeral()),
        loopback_cfg(),
    )
    .await
    .unwrap();
    let ev_legit = core_legit.subscribe();
    let ticket_str = core_victim.snapshot().connection_ticket;
    assert!(
        core_legit
            .send(1, CoreCommand::PairWithTicket { ticket: ticket_str })
            .await
            .accepted
    );

    let (ok_l, ok_v) = tokio::join!(
        accept_pairing_until_done(core_legit.clone(), ev_legit),
        accept_pairing_until_done(core_victim.clone(), ev_victim),
    );
    assert!(ok_l && ok_v);
    assert!(trust_victim.is_trusted(&dev_legit).unwrap());

    core_legit.shutdown().await;
    core_victim.shutdown().await;
}

#[tokio::test]
async fn test_trust_persistence_failure_releases_slot_and_prompt() {
    let id_a = LocalIdentity::generate("alice").unwrap();
    let id_b = LocalIdentity::generate("bob-failing-disk").unwrap();
    let trust_a = Arc::new(FileTrustStore::ephemeral());
    let trust_b: Arc<dyn TrustStore> = Arc::new(FailingTrustStore);

    let core_a = start_core(id_a, trust_a, loopback_cfg()).await.unwrap();
    let core_b = start_core(id_b, trust_b, loopback_cfg()).await.unwrap();
    let ticket_b = core_b.snapshot().connection_ticket;

    let mut ev_a = core_a.subscribe();
    let mut ev_b = core_b.subscribe();
    assert!(
        core_a
            .send(1, CoreCommand::PairWithTicket { ticket: ticket_b })
            .await
            .accepted
    );

    let (term_a, fail_b) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match ev_a.recv().await {
                    Ok(CoreEvent::PairingPrompt { session_id_hex, .. }) => {
                        let _ = core_a
                            .send(
                                2,
                                CoreCommand::RespondToPairing {
                                    session_id_hex,
                                    accept: true,
                                },
                            )
                            .await;
                    }
                    Ok(CoreEvent::PairingCompleted { .. } | CoreEvent::PairingFailed { .. }) => {
                        return true;
                    }
                    _ => {}
                }
            }
        }),
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match ev_b.recv().await {
                    Ok(CoreEvent::PairingPrompt { session_id_hex, .. }) => {
                        let _ = core_b
                            .send(
                                2,
                                CoreCommand::RespondToPairing {
                                    session_id_hex,
                                    accept: true,
                                },
                            )
                            .await;
                    }
                    Ok(CoreEvent::PairingFailed { reason, .. }) => return reason,
                    _ => {}
                }
            }
        }),
    );
    assert!(
        term_a.unwrap_or(false),
        "initiator must terminate cleanly without hanging"
    );
    let reason = fail_b.expect("failing trust store must emit PairingFailed");
    assert!(
        reason.contains("simulated disk-full"),
        "unexpected reason: {reason}"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        core_a.active_pairing_count().await,
        0,
        "initiator slot leaked"
    );
    assert!(
        core_a.snapshot().pending_pairings.is_empty(),
        "initiator prompt leaked"
    );
    assert_eq!(
        core_b.active_pairing_count().await,
        0,
        "slot leaked after trust_device failure"
    );
    assert!(
        core_b.snapshot().pending_pairings.is_empty(),
        "prompt leaked after trust_device failure"
    );

    core_a.shutdown().await;
    core_b.shutdown().await;
}
