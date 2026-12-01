use std::sync::Arc;
use std::time::{Duration, Instant};

use dropsite_core::wire::{
    read_cbor_frame, run_identity_handshake_with_caps, write_cbor_frame, write_stream_kind,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, TransferBudgetConfig, TransferState,
    start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, ErrorCode, HandshakeRole, MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V1,
    STREAM_KIND_TRANSFER_CONTROL, TransferId, TransferMessage, TransferOffer,
};
use dropsite_transport::{ConnectionTicket, InterfacePolicy, IrohEndpoint, LanTransportConfig};

use super::core_slice1_p1_06_07_regressions::BarrierFreeSpaceProvider;

fn loopback_cfg() -> LanTransportConfig {
    LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    }
}

fn trust_pair(a: &LocalIdentity, ta: &FileTrustStore, b: &LocalIdentity, tb: &FileTrustStore) {
    ta.trust_device(TrustedDeviceRecord {
        device_id: b.device_id(),
        user_id: b.user_id(),
        device_label: b.certificate().device_label.clone(),
        trusted_at_unix: 1,
    })
    .unwrap();
    tb.trust_device(TrustedDeviceRecord {
        device_id: a.device_id(),
        user_id: a.user_id(),
        device_label: a.certificate().device_label.clone(),
        trusted_at_unix: 1,
    })
    .unwrap();
}

#[tokio::test]
async fn test_p1_01_revocation_between_consent_and_activation_prevents_accept() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("alice").unwrap();
    let dev_a = id_a.device_id();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);
    let free_space = Arc::new(BarrierFreeSpaceProvider::new(u64::MAX));

    let core_b = start_core_with_config(
        id_b,
        trust_b.clone(),
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            free_space: Some(free_space.clone()),
            advertise_single_file_transfer: true,
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut ev_b = core_b.subscribe();
    let ticket_b = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket_b).await.unwrap();
    run_identity_handshake_with_caps(
        &conn,
        ep.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        true,
    )
    .await
    .unwrap();

    let (mut s, mut r) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s,
        &TransferMessage::Offer(TransferOffer {
            version: PROTOCOL_VERSION_V1,
            transfer_id: TransferId([0x77; 16]),
            file_name: "race.txt".into(),
            total_bytes: 32,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let lid = wait_offer_id(&mut ev_b).await;

    assert!(
        core_b
            .send(
                1,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid,
                    accept: true
                }
            )
            .await
            .accepted
    );
    // Pause post-consent activation before its authorization check, then revoke
    // directly in the store, independently of the core's trust command.
    let barrier = free_space.clone();
    assert!(
        tokio::task::spawn_blocking(move || barrier.wait_entered(Duration::from_secs(3)))
            .await
            .unwrap(),
        "post-consent free-space check did not start"
    );
    assert!(trust_b.revoke_device(&dev_a).unwrap());
    free_space.release();

    let rep: TransferMessage = read_cbor_frame(&mut r, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(
        !matches!(rep, TransferMessage::Accept(_)),
        "revoked peer must NEVER receive TransferAccept after trust removal, got {rep:?}"
    );
    assert!(core_b.snapshot().active_transfers.is_empty());

    ep.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_p1_05_and_p2_early_cancel_dispatcher_responsiveness_and_default_gate() {
    let src_dir = tempfile::tempdir().unwrap();
    let f = src_dir.path().join("big.txt");
    std::fs::write(&f, b"payload").unwrap();

    // P2: Disabled capability (advertise_single_file_transfer=false) rejects BOTH inbound 0x04 and local SendFile!
    let id_a = LocalIdentity::generate("alice").unwrap();
    let id_b = LocalIdentity::generate("bob-default").unwrap();
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);
    let core_disabled = start_core_with_config(
        id_b,
        trust_b,
        CoreConfig {
            transport: loopback_cfg(),
            advertise_single_file_transfer: false,
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let def_ticket_str = core_disabled.snapshot().connection_ticket;
    let local_send_disabled = core_disabled
        .send(
            1,
            CoreCommand::SendFile {
                ticket: def_ticket_str.clone(),
                source_path: f.clone(),
            },
        )
        .await;
    assert!(
        !local_send_disabled.accepted,
        "local SendFile must be rejected when capability is disabled"
    );
    let def_ticket = ConnectionTicket::decode_string(&def_ticket_str).unwrap();
    let ep_a = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn_a = ep_a.connect_ticket(&def_ticket).await.unwrap();
    run_identity_handshake_with_caps(
        &conn_a,
        ep_a.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        true,
    )
    .await
    .unwrap();
    let (mut s_def, mut r_def) = conn_a.open_bi().await.unwrap();
    write_stream_kind(&mut s_def, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    let rep_def: TransferMessage = read_cbor_frame(&mut r_def, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(
        matches!(rep_def, TransferMessage::Error(ref e) if e.code == ErrorCode::UnsupportedCapability),
        "disabled capability must reject inbound 0x04 with UnsupportedCapability, got {rep_def:?}"
    );
    ep_a.close().await;
    core_disabled.shutdown().await;

    // P1-05 + P2: Early outbound cancel during stalled handshake + non-blocking PingTrustedPeer.
    let stalled_ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let stalled_ticket = stalled_ep
        .connection_ticket()
        .unwrap()
        .encode_string()
        .unwrap();
    let stop_stalled = Arc::new(tokio::sync::Notify::new());
    let accept_task = tokio::spawn({
        let ep = stalled_ep.clone();
        let stop = stop_stalled.clone();
        async move {
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    res = ep.accept() => {
                        if let Some(Ok(conn)) = res { held.push(conn); } else { break; }
                    }
                }
            }
            for c in held {
                c.close(0, b"test-stop");
            }
        }
    });

    let core_a = start_core_with_config(
        id_a,
        trust_a,
        CoreConfig {
            transport: loopback_cfg(),
            connect_timeout: Duration::from_secs(2),
            handshake_timeout: Duration::from_millis(1200),
            advertise_single_file_transfer: true,
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut ev_a = core_a.subscribe();

    let start_res = core_a
        .send(
            1,
            CoreCommand::SendFile {
                ticket: stalled_ticket.clone(),
                source_path: f,
            },
        )
        .await;
    assert!(start_res.accepted);
    let local_id: u64 = start_res
        .message
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert!(core_a.snapshot().active_transfers.contains_key(&local_id));
    let t0 = Instant::now();
    let cancel_res = core_a
        .send(2, CoreCommand::CancelTransfer { local_id })
        .await;
    assert!(
        cancel_res.accepted,
        "CancelTransfer must work during setup: {}",
        cancel_res.message
    );
    assert!(matches!(
        wait_terminal(&mut ev_a).await,
        TransferState::Cancelled { .. }
    ));
    assert!(t0.elapsed() < Duration::from_secs(1));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());

    let core_ping = core_a.clone();
    let ping_ticket = stalled_ticket.clone();
    let ping_task = tokio::spawn(async move {
        core_ping
            .send(
                3,
                CoreCommand::PingTrustedPeer {
                    ticket: ping_ticket,
                    seq: 1,
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    let t_cmd = Instant::now();
    let _ = core_a
        .send(
            4,
            CoreCommand::RevokeTrust {
                device_id: dropsite_identity::DeviceId::from_ed25519_bytes([9; 32]),
            },
        )
        .await;
    assert!(
        t_cmd.elapsed() < Duration::from_millis(300),
        "stalled ping blocked command loop"
    );

    stop_stalled.notify_one();
    let _ = accept_task.await;
    stalled_ep.close().await;
    let ping_res = tokio::time::timeout(Duration::from_secs(3), ping_task)
        .await
        .expect("ping should terminate within connect/handshake deadline")
        .unwrap();
    assert!(!ping_res.accepted);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    core_a.shutdown().await;
}

async fn wait_offer_id(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> u64 {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(CoreEvent::TransferOfferReceived { local_id, .. }) = rx.recv().await {
                return local_id;
            }
        }
    })
    .await
    .expect("timed out waiting for TransferOfferReceived")
}

async fn wait_terminal(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> TransferState {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(CoreEvent::TransferTerminal { state, .. }) = rx.recv().await {
                return state;
            }
        }
    })
    .await
    .expect("timed out waiting for TransferTerminal")
}
