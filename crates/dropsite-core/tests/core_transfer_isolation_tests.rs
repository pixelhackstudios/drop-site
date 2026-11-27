use std::sync::Arc;
use std::time::Duration;

use dropsite_core::wire::{
    read_cbor_frame, run_identity_handshake_with_caps, write_cbor_frame, write_stream_kind,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, TransferBudgetConfig, TransferState,
    start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, Capability, HandshakeRole, MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V1,
    STREAM_KIND_TRANSFER_CONTROL, TransferCancel, TransferCancelReason, TransferId,
    TransferMessage, TransferOffer, TransferRejectReason,
};
use dropsite_transport::{ConnectionTicket, InterfacePolicy, IrohEndpoint, LanTransportConfig};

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
async fn test_slice1_default_config_does_not_advertise_transfer_capability() {
    let id_a = LocalIdentity::generate("a").unwrap();
    let id_b = LocalIdentity::generate("b").unwrap();
    let core_b = start_core_with_config(
        id_b,
        Arc::new(FileTrustStore::ephemeral()),
        CoreConfig { transport: loopback_cfg(), ..CoreConfig::default() },
    )
    .await
    .unwrap();
    let ticket = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket).await.unwrap();
    let verified = run_identity_handshake_with_caps(&conn, ep.local_principal(), &id_a, HandshakeRole::Initiator, false)
        .await
        .unwrap();
    assert!(!verified.remote_caps.contains(&Capability::SingleFileTransferV1));
    ep.close().await;
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_same_trusted_peer_same_transfer_id_across_two_connections_isolated() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("sender").unwrap();
    let id_b = LocalIdentity::generate("receiver").unwrap();
    let (trust_a, trust_b) = (Arc::new(FileTrustStore::ephemeral()), Arc::new(FileTrustStore::ephemeral()));
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

    let core_b = start_core_with_config(
        id_b,
        trust_b,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            advertise_single_file_transfer: true,
            transfer_budgets: TransferBudgetConfig { min_free_space_bytes: 1024, ..Default::default() },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut ev_b = core_b.subscribe();
    let ticket = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();
    let shared_tid = TransferId([0xAA; 16]);

    // Two distinct authenticated connections from the SAME trusted device id_a.
    let ep1 = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn1 = ep1.connect_ticket(&ticket).await.unwrap();
    run_identity_handshake_with_caps(&conn1, ep1.local_principal(), &id_a, HandshakeRole::Initiator, true).await.unwrap();

    let ep2 = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn2 = ep2.connect_ticket(&ticket).await.unwrap();
    run_identity_handshake_with_caps(&conn2, ep2.local_principal(), &id_a, HandshakeRole::Initiator, true).await.unwrap();

    let offer = TransferOffer {
        version: PROTOCOL_VERSION_V1,
        transfer_id: shared_tid,
        file_name: "notes.txt".into(),
        total_bytes: 512,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };

    let (mut s1, mut r1) = conn1.open_bi().await.unwrap();
    write_stream_kind(&mut s1, STREAM_KIND_TRANSFER_CONTROL).await.unwrap();
    write_cbor_frame(&mut s1, &TransferMessage::Offer(offer.clone()), MAX_CONTROL_FRAME_BYTES).await.unwrap();
    let lid1 = wait_offer_id(&mut ev_b).await;

    // Duplicate on SAME connection -> rejected with DuplicateTransferId without overwriting lid1.
    let (mut s1_dup, mut r1_dup) = conn1.open_bi().await.unwrap();
    write_stream_kind(&mut s1_dup, STREAM_KIND_TRANSFER_CONTROL).await.unwrap();
    write_cbor_frame(&mut s1_dup, &TransferMessage::Offer(offer.clone()), MAX_CONTROL_FRAME_BYTES).await.unwrap();
    let dup: TransferMessage = read_cbor_frame(&mut r1_dup, MAX_CONTROL_FRAME_BYTES).await.unwrap();
    assert!(matches!(dup, TransferMessage::Reject(r) if r.reason == TransferRejectReason::DuplicateTransferId));

    // Same transfer_id on Connection 2 (distinct h_id) -> distinct local_id_2!
    let (mut s2, _r2) = conn2.open_bi().await.unwrap();
    write_stream_kind(&mut s2, STREAM_KIND_TRANSFER_CONTROL).await.unwrap();
    write_cbor_frame(&mut s2, &TransferMessage::Offer(offer), MAX_CONTROL_FRAME_BYTES).await.unwrap();
    let lid2 = wait_offer_id(&mut ev_b).await;
    assert_ne!(lid1, lid2);

    // Cancelling Connection 2 MUST NOT affect Connection 1's pending offer!
    write_cbor_frame(
        &mut s2,
        &TransferMessage::Cancel(TransferCancel { transfer_id: shared_tid, reason: TransferCancelReason::UserCancelled }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(core_b.snapshot().pending_transfer_offers.contains_key(&lid1));
    assert!(!core_b.snapshot().pending_transfer_offers.contains_key(&lid2));

    assert!(core_b.send(1, CoreCommand::RespondToTransferOffer { local_id: lid1, accept: false }).await.accepted);
    let rej: TransferMessage = read_cbor_frame(&mut r1, MAX_CONTROL_FRAME_BYTES).await.unwrap();
    assert!(matches!(rej, TransferMessage::Reject(_)));

    ep1.close().await;
    ep2.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_trust_revocation_terminates_pending_and_active_transfers() {
    let recv_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let (f1, f2) = (src_dir.path().join("pending.bin"), src_dir.path().join("active.bin"));
    std::fs::write(&f1, b"pending-data").unwrap();
    std::fs::write(&f2, b"active-data").unwrap();

    let id_a = LocalIdentity::generate("alice").unwrap();
    let dev_a = id_a.device_id();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let (trust_a, trust_b) = (Arc::new(FileTrustStore::ephemeral()), Arc::new(FileTrustStore::ephemeral()));
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

    let cfg_a = CoreConfig {
        transport: loopback_cfg(),
        advertise_single_file_transfer: true,
        transfer_budgets: TransferBudgetConfig { min_free_space_bytes: 1024, ..Default::default() },
        ..CoreConfig::default()
    };
    let cfg_b = CoreConfig { receive_dir: Some(recv_dir.path().to_path_buf()), ..cfg_a.clone() };
    let core_a = start_core_with_config(id_a, trust_a, cfg_a).await.unwrap();
    let core_b = start_core_with_config(id_b, trust_b, cfg_b).await.unwrap();
    let ticket_b = core_b.snapshot().connection_ticket;
    let mut ev_b = core_b.subscribe();

    assert!(core_a.send(1, CoreCommand::SendFile { ticket: ticket_b.clone(), source_path: f1 }).await.accepted);
    let _lid1 = wait_offer_id(&mut ev_b).await;
    assert!(core_a.send(2, CoreCommand::SendFile { ticket: ticket_b, source_path: f2 }).await.accepted);
    let lid2 = wait_offer_id(&mut ev_b).await;
    assert!(core_b.send(3, CoreCommand::RespondToTransferOffer { local_id: lid2, accept: true }).await.accepted);

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(CoreEvent::TransferStateChanged { local_id, state: TransferState::Preparing, .. }) = ev_b.recv().await
                && local_id == lid2
            {
                return;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(core_b.budget_snapshot().active_transfers, 1);
    assert_eq!(core_b.budget_snapshot().active_pending_offers, 1);

    assert!(core_b.send(4, CoreCommand::RevokeTrust { device_id: dev_a }).await.accepted);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let snap_b = core_b.snapshot();
    assert!(snap_b.pending_transfer_offers.is_empty() && snap_b.active_transfers.is_empty());
    assert_eq!(snap_b.terminal_transfers.len(), 2);
    assert!(snap_b.terminal_transfers.iter().all(|r| matches!(
        r.view.state,
        TransferState::Cancelled { ref reason } if reason.contains("TrustRevoked")
    )));
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    core_a.shutdown().await;
    core_b.shutdown().await;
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
