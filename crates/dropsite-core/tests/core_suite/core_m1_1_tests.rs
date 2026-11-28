use std::sync::{Arc, Mutex};
use std::time::Duration;

use dropsite_core::wire::{
    read_cbor_frame, run_identity_handshake, write_cbor_frame, write_stream_kind,
};
use dropsite_core::{CoreCommand, CoreEvent, PairingRateLimiter, start_core};
use dropsite_identity::{
    DeviceId, EncryptedFileSecretStore, FileTrustStore, LocalIdentity, SecretBytes, SecretStore,
    TrustPersistenceFaults, TrustStore,
};
use dropsite_protocol::{
    HandshakeRole, MAX_HANDSHAKE_FRAME_BYTES, PairChallenge, PairCommit, PairReveal,
    STREAM_KIND_PAIRING, pair_commit_hash,
};
use dropsite_transport::{ConnectionTicket, InterfacePolicy, IrohEndpoint, LanTransportConfig};
use tokio::sync::broadcast;

fn test_transport_cfg() -> LanTransportConfig {
    LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    }
}

async fn next_pairing_prompt(rx: &mut broadcast::Receiver<CoreEvent>) -> (String, String) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(CoreEvent::PairingPrompt {
                session_id_hex,
                sas_display,
                ..
            }) = rx.recv().await
            {
                return (session_id_hex, sas_display);
            }
        }
    })
    .await
    .expect("timed out waiting for PairingPrompt")
}

async fn wait_for_pairing_done(rx: &mut broadcast::Receiver<CoreEvent>) -> bool {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match rx.recv().await {
                Ok(CoreEvent::PairingCompleted { .. }) => return true,
                Ok(CoreEvent::PairingFailed { .. }) => return false,
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for pairing completion")
}

#[tokio::test]
async fn test_mutual_pairing_grants_durable_trust_and_survives_restart() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let pass = SecretBytes::new(b"test-passphrase-123".to_vec());

    let ks_a = EncryptedFileSecretStore::new(dir_a.path().join("id.ks"), pass.clone()).unwrap();
    let ks_b = EncryptedFileSecretStore::new(dir_b.path().join("id.ks"), pass.clone()).unwrap();
    let id_a = LocalIdentity::generate("node-a").unwrap();
    let id_b = LocalIdentity::generate("node-b").unwrap();
    ks_a.save_identity(&id_a).unwrap();
    ks_b.save_identity(&id_b).unwrap();

    let trust_a = Arc::new(FileTrustStore::open(dir_a.path().join("trust.cbor")).unwrap());
    let trust_b = Arc::new(FileTrustStore::open(dir_b.path().join("trust.cbor")).unwrap());

    let core_a = start_core(
        ks_a.load_identity().unwrap().unwrap(),
        trust_a.clone(),
        test_transport_cfg(),
    )
    .await
    .unwrap();
    let core_b = start_core(
        ks_b.load_identity().unwrap().unwrap(),
        trust_b.clone(),
        test_transport_cfg(),
    )
    .await
    .unwrap();

    // Untrusted peer cannot pass trusted control ping before pairing.
    let ticket_b = core_b.snapshot().connection_ticket;
    let pre_ping = core_a
        .send(
            1,
            CoreCommand::PingTrustedPeer {
                ticket: ticket_b.clone(),
                seq: 1,
            },
        )
        .await;
    assert!(!pre_ping.accepted);

    let mut ev_a = core_a.subscribe();
    let mut ev_b = core_b.subscribe();
    let start_res = core_a
        .send(
            2,
            CoreCommand::PairWithTicket {
                ticket: ticket_b.clone(),
            },
        )
        .await;
    assert!(start_res.accepted);

    let ((sid_a, sas_a), (sid_b, sas_b)) = tokio::join!(
        next_pairing_prompt(&mut ev_a),
        next_pairing_prompt(&mut ev_b)
    );
    assert_eq!(
        sas_a, sas_b,
        "both peers must compute identical 6-digit SAS"
    );
    assert_eq!(sid_a, sid_b);

    // Confirm on BOTH peers -> durable trust granted.
    let (r_a, r_b) = tokio::join!(
        core_a.send(
            3,
            CoreCommand::RespondToPairing {
                session_id_hex: sid_a,
                accept: true
            }
        ),
        core_b.send(
            4,
            CoreCommand::RespondToPairing {
                session_id_hex: sid_b,
                accept: true
            }
        ),
    );
    assert!(r_a.accepted && r_b.accepted);
    let (done_a, done_b) = tokio::join!(
        wait_for_pairing_done(&mut ev_a),
        wait_for_pairing_done(&mut ev_b)
    );
    assert!(done_a && done_b);

    assert!(trust_a.is_trusted(&id_b.device_id()).unwrap());
    assert!(trust_b.is_trusted(&id_a.device_id()).unwrap());

    let ping_ok = core_a
        .send(
            5,
            CoreCommand::PingTrustedPeer {
                ticket: ticket_b,
                seq: 42,
            },
        )
        .await;
    assert!(
        ping_ok.accepted,
        "trusted ping should succeed: {}",
        ping_ok.message
    );

    core_a.shutdown().await;
    core_b.shutdown().await;

    // Reload from disk after restart: identity & durable trust persist!
    let reloaded_trust_a = FileTrustStore::open(dir_a.path().join("trust.cbor")).unwrap();
    let reloaded_trust_b = FileTrustStore::open(dir_b.path().join("trust.cbor")).unwrap();
    assert!(reloaded_trust_a.is_trusted(&id_b.device_id()).unwrap());
    assert!(reloaded_trust_b.is_trusted(&id_a.device_id()).unwrap());
}

#[tokio::test]
async fn failed_trust_file_sync_keeps_core_pairing_and_authorization_denied() {
    let profile_a = tempfile::tempdir().unwrap();
    let profile_b = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("alice").unwrap();
    let device_a = id_a.device_id();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let path_b = profile_b.path().join("trust.cbor");
    let faults = TrustPersistenceFaults::default();
    let trust_a = Arc::new(FileTrustStore::open(profile_a.path().join("trust.cbor")).unwrap());
    let trust_b = Arc::new(FileTrustStore::open_with_faults(&path_b, faults.clone()).unwrap());
    let core_a = start_core(id_a, trust_a, test_transport_cfg())
        .await
        .unwrap();
    let core_b = start_core(id_b, trust_b.clone(), test_transport_cfg())
        .await
        .unwrap();
    let mut events_a = core_a.subscribe();
    let mut events_b = core_b.subscribe();
    faults.fail_after_next_trust_replace();
    assert!(
        core_a
            .send(
                1,
                CoreCommand::PairWithTicket {
                    ticket: core_b.snapshot().connection_ticket.clone(),
                },
            )
            .await
            .accepted
    );
    let ((session_a, sas_a), (session_b, sas_b)) = tokio::join!(
        next_pairing_prompt(&mut events_a),
        next_pairing_prompt(&mut events_b)
    );
    assert_eq!(session_a, session_b);
    assert_eq!(sas_a, sas_b);
    let (response_a, response_b) = tokio::join!(
        core_a.send(
            2,
            CoreCommand::RespondToPairing {
                session_id_hex: session_a,
                accept: true,
            }
        ),
        core_b.send(
            3,
            CoreCommand::RespondToPairing {
                session_id_hex: session_b,
                accept: true,
            }
        )
    );
    assert!(response_a.accepted && response_b.accepted);
    let (_, completed_b) = tokio::join!(
        wait_for_pairing_done(&mut events_a),
        wait_for_pairing_done(&mut events_b)
    );
    assert!(
        !completed_b,
        "a storage-uncertain grant must not report pairing success"
    );
    assert!(!trust_b.is_trusted(&device_a).unwrap());
    assert!(trust_b.trust_generation(&device_a).unwrap().is_none());
    assert!(core_b.snapshot().trusted_devices.is_empty());
    let ping = core_b
        .send(
            4,
            CoreCommand::PingTrustedPeer {
                ticket: core_a.snapshot().connection_ticket.clone(),
                seq: 1,
            },
        )
        .await;
    assert!(!ping.accepted);
    core_a.shutdown().await;
    core_b.shutdown().await;
    let reopened = FileTrustStore::open(&path_b).unwrap();
    assert!(!reopened.is_trusted(&device_a).unwrap());
    assert!(reopened.trust_generation(&device_a).unwrap().is_none());
}

#[tokio::test]
async fn test_rejection_and_interrupted_confirmation_grant_no_trust() {
    let id_a = LocalIdentity::generate("alice").unwrap();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let trust_a = Arc::new(FileTrustStore::ephemeral());
    let trust_b = Arc::new(FileTrustStore::ephemeral());

    let core_a = start_core(id_a, trust_a.clone(), test_transport_cfg())
        .await
        .unwrap();
    let core_b = start_core(id_b, trust_b.clone(), test_transport_cfg())
        .await
        .unwrap();
    let ticket_b = core_b.snapshot().connection_ticket;

    // Case 1: Alice accepts, Bob rejects -> NEITHER grants durable trust.
    let mut ev_a = core_a.subscribe();
    let mut ev_b = core_b.subscribe();
    core_a
        .send(
            1,
            CoreCommand::PairWithTicket {
                ticket: ticket_b.clone(),
            },
        )
        .await;
    let ((sid_a, _), (sid_b, _)) = tokio::join!(
        next_pairing_prompt(&mut ev_a),
        next_pairing_prompt(&mut ev_b)
    );
    let _ = tokio::join!(
        core_a.send(
            2,
            CoreCommand::RespondToPairing {
                session_id_hex: sid_a,
                accept: true
            }
        ),
        core_b.send(
            3,
            CoreCommand::RespondToPairing {
                session_id_hex: sid_b,
                accept: false
            }
        ),
    );
    let (done_a, done_b) = tokio::join!(
        wait_for_pairing_done(&mut ev_a),
        wait_for_pairing_done(&mut ev_b)
    );
    assert!(!done_a && !done_b);
    assert!(trust_a.list_trusted().unwrap().is_empty());
    assert!(trust_b.list_trusted().unwrap().is_empty());

    // Case 2: Alice accepts locally, Bob shuts down before responding -> Alice gets CommitUncertain, NO durable trust!
    core_a
        .send(4, CoreCommand::PairWithTicket { ticket: ticket_b })
        .await;
    let ((sid_a2, _), _) = tokio::join!(
        next_pairing_prompt(&mut ev_a),
        next_pairing_prompt(&mut ev_b)
    );
    core_a
        .send(
            5,
            CoreCommand::RespondToPairing {
                session_id_hex: sid_a2,
                accept: true,
            },
        )
        .await;
    core_b.shutdown().await;
    let done_a2 = wait_for_pairing_done(&mut ev_a).await;
    assert!(
        !done_a2,
        "interrupted confirmation must NOT grant durable trust"
    );
    assert!(trust_a.list_trusted().unwrap().is_empty());
    core_a.shutdown().await;
}

#[tokio::test]
async fn test_asymmetric_trust_detection_and_repair_recovery() {
    let id_a = LocalIdentity::generate("dev-a").unwrap();
    let id_b = LocalIdentity::generate("dev-b").unwrap();
    let dev_a_id = id_a.device_id();
    let trust_a = Arc::new(FileTrustStore::ephemeral());
    let trust_b = Arc::new(FileTrustStore::ephemeral());

    let core_a = start_core(id_a, trust_a.clone(), test_transport_cfg())
        .await
        .unwrap();
    let core_b = start_core(id_b, trust_b.clone(), test_transport_cfg())
        .await
        .unwrap();
    let ticket_b = core_b.snapshot().connection_ticket;

    // Pair initially.
    let mut ev_a = core_a.subscribe();
    let mut ev_b = core_b.subscribe();
    core_a
        .send(
            1,
            CoreCommand::PairWithTicket {
                ticket: ticket_b.clone(),
            },
        )
        .await;
    let ((sa, _), (sb, _)) = tokio::join!(
        next_pairing_prompt(&mut ev_a),
        next_pairing_prompt(&mut ev_b)
    );
    let _ = tokio::join!(
        core_a.send(
            2,
            CoreCommand::RespondToPairing {
                session_id_hex: sa,
                accept: true
            }
        ),
        core_b.send(
            3,
            CoreCommand::RespondToPairing {
                session_id_hex: sb,
                accept: true
            }
        ),
    );
    assert!(
        tokio::join!(
            wait_for_pairing_done(&mut ev_a),
            wait_for_pairing_done(&mut ev_b)
        ) == (true, true)
    );

    // Simulate asymmetric trust: Bob revokes Alice while Alice still trusts Bob.
    assert!(
        core_b
            .send(
                4,
                CoreCommand::RevokeTrust {
                    device_id: dev_a_id
                }
            )
            .await
            .accepted
    );
    let ping = core_a
        .send(
            5,
            CoreCommand::PingTrustedPeer {
                ticket: ticket_b.clone(),
                seq: 7,
            },
        )
        .await;
    assert!(!ping.accepted);
    assert!(
        ping.message.contains("does not trust"),
        "got: {}",
        ping.message
    );

    // Re-pair recovers mutual trust cleanly.
    core_a
        .send(
            6,
            CoreCommand::PairWithTicket {
                ticket: ticket_b.clone(),
            },
        )
        .await;
    let ((sa2, sas1), (sb2, sas2)) = tokio::join!(
        next_pairing_prompt(&mut ev_a),
        next_pairing_prompt(&mut ev_b)
    );
    assert_eq!(sas1, sas2);
    let _ = tokio::join!(
        core_a.send(
            7,
            CoreCommand::RespondToPairing {
                session_id_hex: sa2,
                accept: true
            }
        ),
        core_b.send(
            8,
            CoreCommand::RespondToPairing {
                session_id_hex: sb2,
                accept: true
            }
        ),
    );
    assert!(
        tokio::join!(
            wait_for_pairing_done(&mut ev_a),
            wait_for_pairing_done(&mut ev_b)
        ) == (true, true)
    );
    assert!(
        core_a
            .send(
                9,
                CoreCommand::PingTrustedPeer {
                    ticket: ticket_b,
                    seq: 8
                }
            )
            .await
            .accepted
    );

    core_a.shutdown().await;
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_hostile_peer_commitment_tampering_and_rate_limiting() {
    let victim_id = LocalIdentity::generate("victim").unwrap();
    let victim_trust = Arc::new(FileTrustStore::ephemeral());
    let victim_core = start_core(victim_id, victim_trust.clone(), test_transport_cfg())
        .await
        .unwrap();
    let ticket =
        ConnectionTicket::decode_string(&victim_core.snapshot().connection_ticket).unwrap();

    // Hostile peer completes IdentityHandshake, sends valid PairCommit, reads PairChallenge,
    // then sends a TAMPERED r_i in PairReveal attempting to grind the SAS!
    let attacker_ep = IrohEndpoint::bind(test_transport_cfg()).await.unwrap();
    let attacker_id = LocalIdentity::generate("hostile").unwrap();
    let conn = attacker_ep.connect_ticket(&ticket).await.unwrap();
    let verified = run_identity_handshake(
        &conn,
        attacker_ep.local_principal(),
        &attacker_id,
        HandshakeRole::Initiator,
    )
    .await
    .unwrap();

    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut send, STREAM_KIND_PAIRING)
        .await
        .unwrap();
    let sid = [0x99u8; 16];
    let r_i = [0x11u8; 32];
    let commit_i = pair_commit_hash(&verified.h_id, &sid, &r_i).unwrap();
    write_cbor_frame(
        &mut send,
        &PairCommit {
            pair_session_id: sid,
            commit_i,
        },
        MAX_HANDSHAKE_FRAME_BYTES,
    )
    .await
    .unwrap();
    let _challenge: PairChallenge = read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES)
        .await
        .unwrap();

    // Substitute tampered r_i' -> Responder MUST reject and never prompt or trust.
    let mut tampered_r_i = r_i;
    tampered_r_i[0] ^= 0xFF;
    write_cbor_frame(
        &mut send,
        &PairReveal {
            pair_session_id: sid,
            r_i: tampered_r_i,
        },
        MAX_HANDSHAKE_FRAME_BYTES,
    )
    .await
    .unwrap();
    let _ = send.finish();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(victim_trust.list_trusted().unwrap().is_empty());
    assert!(victim_core.snapshot().pending_pairings.is_empty());

    // Verify global + per-peer rate limiter defeats DeviceId rotation flood.
    let mut rl = PairingRateLimiter::new(3, 4, 2);
    for i in 0..4u8 {
        let ephemeral_peer = DeviceId::from_ed25519_bytes([i + 1; 32]);
        assert!(rl.try_begin(ephemeral_peer, format!("s{i}")).is_ok());
        rl.finish(&ephemeral_peer, true);
    }
    let fifth_rotated_peer = DeviceId::from_ed25519_bytes([99; 32]);
    assert!(
        rl.try_begin(fifth_rotated_peer, "s5".into()).is_err(),
        "global rate limit must block ephemeral DeviceId rotation"
    );

    attacker_ep.close().await;
    victim_core.shutdown().await;
}

#[tokio::test]
async fn test_tracing_redacts_secrets_and_sas_codes() {
    #[derive(Clone, Default)]
    struct BufWriter(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for BufWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = BufWriter::default();
    let make = {
        let b = buf.clone();
        move || b.clone()
    };
    let subscriber = tracing_subscriber::fmt()
        .with_writer(make)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let id_a = LocalIdentity::generate("log-a").unwrap();
    let id_b = LocalIdentity::generate("log-b").unwrap();
    let core_a = start_core(
        id_a,
        Arc::new(FileTrustStore::ephemeral()),
        test_transport_cfg(),
    )
    .await
    .unwrap();
    let core_b = start_core(
        id_b,
        Arc::new(FileTrustStore::ephemeral()),
        test_transport_cfg(),
    )
    .await
    .unwrap();
    let ticket_b = core_b.snapshot().connection_ticket;

    let mut ev_a = core_a.subscribe();
    let mut ev_b = core_b.subscribe();
    core_a
        .send(1, CoreCommand::PairWithTicket { ticket: ticket_b })
        .await;
    let ((sa, sas_a), (sb, _)) = tokio::join!(
        next_pairing_prompt(&mut ev_a),
        next_pairing_prompt(&mut ev_b)
    );
    let _ = tokio::join!(
        core_a.send(
            2,
            CoreCommand::RespondToPairing {
                session_id_hex: sa,
                accept: true
            }
        ),
        core_b.send(
            3,
            CoreCommand::RespondToPairing {
                session_id_hex: sb,
                accept: true
            }
        ),
    );
    let _ = tokio::join!(
        wait_for_pairing_done(&mut ev_a),
        wait_for_pairing_done(&mut ev_b)
    );
    core_a.shutdown().await;
    core_b.shutdown().await;

    let logs = String::from_utf8_lossy(&buf.0.lock().unwrap()).to_string();
    assert!(
        !logs.contains(&sas_a),
        "INV-OBS-01 violation: SAS code leaked into tracing logs: {logs}"
    );
}
