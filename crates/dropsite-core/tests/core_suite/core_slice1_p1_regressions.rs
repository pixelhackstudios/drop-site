use std::sync::Arc;
use std::time::Duration;

use dropsite_core::wire::{
    read_cbor_frame, run_identity_handshake_with_caps, write_cbor_frame, write_stream_kind,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, MockFreeSpaceProvider,
    TransferBudgetConfig, start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, ControlMessage, ErrorCode, HandshakeRole, MAX_CONTROL_FRAME_BYTES,
    PROTOCOL_VERSION_V1, STREAM_KIND_CONTROL, STREAM_KIND_TRANSFER_CONTROL, TransferId,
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
async fn test_p1_01_revocation_between_pre_decode_trust_check_and_offer_registration() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("alice").unwrap();
    let dev_a = id_a.device_id();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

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
    let ticket = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket).await.unwrap();
    run_identity_handshake_with_caps(
        &conn,
        ep.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        true,
    )
    .await
    .unwrap();

    // Open 0x04 and pause so Bob passes the pre-decode trust check and waits for Offer bytes.
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut send, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Revoke Alice's trust BEFORE Alice sends TransferOffer!
    assert!(
        core_b
            .send(1, CoreCommand::RevokeTrust { device_id: dev_a })
            .await
            .accepted
    );

    write_cbor_frame(
        &mut send,
        &TransferMessage::Offer(TransferOffer {
            version: PROTOCOL_VERSION_V1,
            transfer_id: TransferId([0x11; 16]),
            file_name: "after-revoke.txt".into(),
            total_bytes: 128,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();

    let reply: TransferMessage = read_cbor_frame(&mut recv, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(
        matches!(reply, TransferMessage::Reject(ref r) if r.reason == TransferRejectReason::NotTrusted)
            || matches!(reply, TransferMessage::Error(ref e) if e.code == ErrorCode::NotTrusted),
        "revoked peer must not register offer after revocation, got {reply:?}"
    );
    assert!(core_b.snapshot().pending_transfer_offers.is_empty());

    ep.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_p1_02_concurrent_offers_and_shrinking_space_cannot_overcommit_storage() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("alice").unwrap();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

    // 10_000 available, 1_000 floor => max 9_000 usable. Two 7_000-byte offers = 14_000 > 9_000!
    let mock_fs = Arc::new(MockFreeSpaceProvider::new(10_000));
    let core_b = start_core_with_config(
        id_b,
        trust_b,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            advertise_single_file_transfer: true,
            free_space: Some(mock_fs.clone()),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1_000,
                max_staging_bytes: 0,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut ev_b = core_b.subscribe();
    let ticket = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket).await.unwrap();
    run_identity_handshake_with_caps(
        &conn,
        ep.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        true,
    )
    .await
    .unwrap();

    let (mut s1, mut r1) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s1, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s1,
        &TransferMessage::Offer(TransferOffer {
            version: PROTOCOL_VERSION_V1,
            transfer_id: TransferId([1; 16]),
            file_name: "a.bin".into(),
            total_bytes: 7_000,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let lid1 = wait_offer_id(&mut ev_b).await;

    let (mut s2, mut r2) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s2, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s2,
        &TransferMessage::Offer(TransferOffer {
            version: PROTOCOL_VERSION_V1,
            transfer_id: TransferId([2; 16]),
            file_name: "b.bin".into(),
            total_bytes: 7_000,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let lid2 = wait_offer_id(&mut ev_b).await;

    assert!(
        core_b
            .send(
                1,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid1,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let rep1: TransferMessage = read_cbor_frame(&mut r1, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(matches!(rep1, TransferMessage::Accept(_)));

    assert!(
        core_b
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid2,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let rep2: TransferMessage = read_cbor_frame(&mut r2, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(
        matches!(rep2, TransferMessage::Reject(ref r) if r.reason == TransferRejectReason::InsufficientStorage),
        "second offer must not overcommit storage, got {rep2:?}"
    );
    assert_eq!(core_b.budget_snapshot().reserved_staging_bytes, 7_000);

    // 3rd offer fits preflight (1_500 + 7_000 + 1_000 = 9_500 <= 10_000), then disk shrinks before accept!
    let (mut s3, mut r3) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s3, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s3,
        &TransferMessage::Offer(TransferOffer {
            version: PROTOCOL_VERSION_V1,
            transfer_id: TransferId([3; 16]),
            file_name: "c.bin".into(),
            total_bytes: 1_500,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let lid3 = wait_offer_id(&mut ev_b).await;
    mock_fs.set_available_bytes(8_000);
    assert!(
        core_b
            .send(
                3,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid3,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let rep3: TransferMessage = read_cbor_frame(&mut r3, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(
        matches!(rep3, TransferMessage::Reject(ref r) if r.reason == TransferRejectReason::InsufficientStorage),
        "shrunk free space must reject at accept, got {rep3:?}"
    );

    ep.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_p1_03_stalled_control_streams_stay_within_admission_budget() {
    let id_a = LocalIdentity::generate("alice").unwrap();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

    let core_b = start_core_with_config(
        id_b,
        trust_b,
        CoreConfig {
            transport: loopback_cfg(),
            stream_setup_timeout: Duration::from_millis(600),
            transfer_budgets: TransferBudgetConfig {
                max_pre_offer_streams: 2,
                max_pre_offer_streams_per_peer: 2,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let ticket = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket).await.unwrap();
    run_identity_handshake_with_caps(
        &conn,
        ep.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        false,
    )
    .await
    .unwrap();

    let mut stalled = Vec::new();
    for _ in 0..2 {
        let (mut s, r) = conn.open_bi().await.unwrap();
        write_stream_kind(&mut s, STREAM_KIND_CONTROL)
            .await
            .unwrap();
        stalled.push((s, r));
    }
    tokio::time::sleep(Duration::from_millis(60)).await;

    // A 3rd control stream MUST be stopped rather than answered with Pong while 2 are stalled!
    let (mut s3, mut r3) = conn.open_bi().await.unwrap();
    let _ = write_stream_kind(&mut s3, STREAM_KIND_CONTROL).await;
    let _ = write_cbor_frame(
        &mut s3,
        &ControlMessage::Ping { seq: 99 },
        MAX_CONTROL_FRAME_BYTES,
    )
    .await;
    let _ = s3.finish();
    let reply = tokio::time::timeout(
        Duration::from_millis(250),
        read_cbor_frame::<ControlMessage>(&mut r3, MAX_CONTROL_FRAME_BYTES),
    )
    .await;
    assert!(
        !matches!(reply, Ok(Ok(ControlMessage::Pong { .. }))),
        "3rd control stream bypassed stream admission cap while 2 control streams were stalled!"
    );

    drop(stalled);
    ep.close().await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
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
