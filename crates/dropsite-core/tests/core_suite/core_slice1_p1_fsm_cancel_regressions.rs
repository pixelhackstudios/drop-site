use std::sync::Arc;
use std::time::Duration;

use dropsite_core::wire::{
    read_cbor_frame, run_identity_handshake_with_caps, write_cbor_frame, write_stream_kind,
};
use dropsite_core::{
    CoreCommand, CoreConfig, CoreEvent, TransferBudgetConfig, TransferState, start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, HandshakeRole, MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V1,
    STREAM_KIND_TRANSFER_CONTROL, TransferCancel, TransferCancelReason, TransferId,
    TransferMessage, TransferOffer, TransferReject, TransferRejectReason,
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
async fn test_p1_04_wrong_transfer_id_cancel_and_reject_produce_protocol_violation() {
    let recv_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let f = src_dir.path().join("doc.txt");
    std::fs::write(&f, b"hello").unwrap();

    let id_a = LocalIdentity::generate("alice").unwrap();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

    // 1. Inbound pre-consent wrong-ID TransferCancel -> Failed (ProtocolViolation).
    let core_b = start_core_with_config(
        id_b,
        trust_b,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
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

    let (mut s, _r) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s,
        &TransferMessage::Offer(TransferOffer {
            version: PROTOCOL_VERSION_V1,
            transfer_id: TransferId([0xAA; 16]),
            file_name: "doc.txt".into(),
            total_bytes: 5,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let _lid = wait_offer_id(&mut ev_b).await;
    write_cbor_frame(
        &mut s,
        &TransferMessage::Cancel(TransferCancel {
            transfer_id: TransferId([0xBB; 16]),
            reason: TransferCancelReason::UserCancelled,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let term_b = wait_terminal(&mut ev_b).await;
    assert!(
        matches!(term_b, TransferState::Failed { .. }),
        "got {term_b:?}"
    );
    ep.close().await;
    core_b.shutdown().await;

    // 2. Inbound post-consent (Preparing) wrong-ID TransferCancel -> Failed.
    let tc = Arc::new(FileTrustStore::ephemeral());
    tc.trust_device(TrustedDeviceRecord {
        device_id: id_a.device_id(),
        user_id: id_a.user_id(),
        device_label: "alice".into(),
        trusted_at_unix: 1,
    })
    .unwrap();
    let core_c = start_core_with_config(
        LocalIdentity::generate("charlie").unwrap(),
        tc,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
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
    let mut ev_c = core_c.subscribe();
    let ticket_c = ConnectionTicket::decode_string(&core_c.snapshot().connection_ticket).unwrap();
    let ep_c = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn_c = ep_c.connect_ticket(&ticket_c).await.unwrap();
    run_identity_handshake_with_caps(
        &conn_c,
        ep_c.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        true,
    )
    .await
    .unwrap();
    let (mut sc, mut rc) = conn_c.open_bi().await.unwrap();
    write_stream_kind(&mut sc, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut sc,
        &TransferMessage::Offer(TransferOffer {
            version: PROTOCOL_VERSION_V1,
            transfer_id: TransferId([0xCC; 16]),
            file_name: "post.txt".into(),
            total_bytes: 5,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let lid_c = wait_offer_id(&mut ev_c).await;
    assert!(
        core_c
            .send(
                1,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid_c,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let acc: TransferMessage = read_cbor_frame(&mut rc, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(matches!(acc, TransferMessage::Accept(_)));
    write_cbor_frame(
        &mut sc,
        &TransferMessage::Cancel(TransferCancel {
            transfer_id: TransferId([0xDD; 16]),
            reason: TransferCancelReason::UserCancelled,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let term_c = wait_terminal(&mut ev_c).await;
    assert!(
        matches!(term_c, TransferState::Failed { .. }),
        "got {term_c:?}"
    );
    ep_c.close().await;
    core_c.shutdown().await;

    // 3. Outbound wrong-ID TransferReject -> Failed (ProtocolViolation).
    let fake_id = LocalIdentity::generate("fake-bob").unwrap();
    trust_a
        .trust_device(TrustedDeviceRecord {
            device_id: fake_id.device_id(),
            user_id: fake_id.user_id(),
            device_label: "fake-bob".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let fake_ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let fake_ticket = fake_ep
        .connection_ticket()
        .unwrap()
        .encode_string()
        .unwrap();
    let fake_task = tokio::spawn({
        let ep = fake_ep.clone();
        async move {
            let conn = ep.accept().await.unwrap().unwrap();
            run_identity_handshake_with_caps(
                &conn,
                ep.local_principal(),
                &fake_id,
                HandshakeRole::Responder,
                true,
            )
            .await
            .unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut k = [0u8; 1];
            recv.read_exact(&mut k).await.unwrap();
            let _offer: TransferMessage = read_cbor_frame(&mut recv, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap();
            write_cbor_frame(
                &mut send,
                &TransferMessage::Reject(TransferReject {
                    transfer_id: TransferId([0xFF; 16]),
                    reason: TransferRejectReason::UserDeclined,
                }),
                MAX_CONTROL_FRAME_BYTES,
            )
            .await
            .unwrap();
            let _ = send.finish();
            let _ = send.wait_acknowledged().await;
        }
    });

    let core_a = start_core_with_config(
        id_a,
        trust_a,
        CoreConfig {
            transport: loopback_cfg(),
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
    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFile {
                    ticket: fake_ticket,
                    source_path: f
                }
            )
            .await
            .accepted
    );
    let term_a = wait_terminal(&mut ev_a).await;
    assert!(
        matches!(term_a, TransferState::Failed { .. }),
        "got {term_a:?}"
    );
    let _ = fake_task.await;
    fake_ep.close().await;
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
