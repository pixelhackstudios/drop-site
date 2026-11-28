use std::sync::Arc;
use std::time::Duration;

use dropsite_core::wire::{
    read_cbor_frame, run_identity_handshake_with_caps, write_cbor_frame, write_stream_kind,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, MockFreeSpaceProvider,
    TransferBudgetConfig, TransferState, start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, ErrorCode, HandshakeRole, MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V1,
    STREAM_KIND_TRANSFER_CONTROL, TransferId, TransferMessage, TransferOffer, TransferRejectReason,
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

fn transfer_cfg(receive_dir: Option<std::path::PathBuf>) -> CoreConfig {
    CoreConfig {
        transport: loopback_cfg(),
        receive_dir,
        advertise_single_file_transfer: true,
        transfer_consent_timeout: Duration::from_secs(5),
        transfer_idle_timeout: Duration::from_secs(2),
        transfer_budgets: TransferBudgetConfig {
            min_free_space_bytes: 1024,
            ..TransferBudgetConfig::default()
        },
        ..CoreConfig::default()
    }
}

#[tokio::test]
async fn test_untrusted_peer_rejected_before_offer_cbor_decode() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_recv = LocalIdentity::generate("receiver").unwrap();
    let id_untrusted = LocalIdentity::generate("untrusted").unwrap();
    let core_recv = start_core_with_config(
        id_recv,
        Arc::new(FileTrustStore::ephemeral()),
        transfer_cfg(Some(recv_dir.path().to_path_buf())),
    )
    .await
    .unwrap();
    let ticket = ConnectionTicket::decode_string(&core_recv.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket).await.unwrap();
    run_identity_handshake_with_caps(
        &conn,
        ep.local_principal(),
        &id_untrusted,
        HandshakeRole::Initiator,
        true,
    )
    .await
    .unwrap();

    // Unparseable garbage after STREAM_KIND_TRANSFER_CONTROL -> MUST fail with NotTrusted BEFORE decode!
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut send, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    send.write_all(&[0xFF, 0xFF, 0xFF, 0xFF, 0xDE, 0xAD])
        .await
        .unwrap();
    let _ = send.finish();

    let reply: TransferMessage = read_cbor_frame(&mut recv, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(matches!(reply, TransferMessage::Error(e) if e.code == ErrorCode::NotTrusted));
    assert!(core_recv.snapshot().pending_transfer_offers.is_empty());

    ep.close().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(core_recv.budget_snapshot(), BudgetSnapshot::default());
    core_recv.shutdown().await;
}

#[tokio::test]
async fn test_hostile_filename_and_insufficient_space_rejected_before_consent() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("sender").unwrap();
    let id_b = LocalIdentity::generate("receiver").unwrap();
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

    let mut cfg = transfer_cfg(Some(recv_dir.path().to_path_buf()));
    cfg.free_space = Some(Arc::new(MockFreeSpaceProvider::new(4096)));
    let core_b = start_core_with_config(id_b, trust_b, cfg).await.unwrap();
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

    for (tid, name, size, expected) in [
        (
            [1; 16],
            "COM\u{00B9}.txt",
            100u64,
            TransferRejectReason::InvalidOffer,
        ),
        (
            [2; 16],
            "big.bin",
            3500u64,
            TransferRejectReason::InsufficientStorage,
        ),
    ] {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        write_stream_kind(&mut s, STREAM_KIND_TRANSFER_CONTROL)
            .await
            .unwrap();
        write_cbor_frame(
            &mut s,
            &TransferMessage::Offer(TransferOffer {
                version: PROTOCOL_VERSION_V1,
                transfer_id: TransferId(tid),
                file_name: name.into(),
                total_bytes: size,
                chunk_group_log: BAO_CHUNK_GROUP_LOG,
            }),
            MAX_CONTROL_FRAME_BYTES,
        )
        .await
        .unwrap();
        let resp: TransferMessage = read_cbor_frame(&mut r, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap();
        assert!(matches!(resp, TransferMessage::Reject(rej) if rej.reason == expected));
    }
    assert!(core_b.snapshot().pending_transfer_offers.is_empty());

    ep.close().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_explicit_consent_reject_timeout_and_pre_offer_source_swap() {
    let recv_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let src_file = src_dir.path().join("contract.pdf");
    std::fs::write(&src_file, b"original-16-byte").unwrap();

    let id_a = LocalIdentity::generate("alice").unwrap();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

    let core_a = start_core_with_config(id_a, trust_a, transfer_cfg(None))
        .await
        .unwrap();
    let mut cfg_b = transfer_cfg(Some(recv_dir.path().to_path_buf()));
    cfg_b.transfer_consent_timeout = Duration::from_millis(400);
    let core_b = start_core_with_config(id_b, trust_b, cfg_b).await.unwrap();
    let ticket_b = core_b.snapshot().connection_ticket;
    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());

    // 1. Explicit Reject.
    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFile {
                    ticket: ticket_b.clone(),
                    source_path: src_file.clone()
                }
            )
            .await
            .accepted
    );
    let lid = wait_offer_id(&mut ev_b).await;
    assert!(
        core_b
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid,
                    accept: false
                }
            )
            .await
            .accepted
    );
    assert!(matches!(
        wait_terminal(&mut ev_a).await,
        TransferState::Rejected { .. }
    ));
    assert!(
        matches!(wait_terminal(&mut ev_b).await, TransferState::Rejected { ref reason } if reason == "UserDeclined")
    );

    // 2. Consent timeout.
    assert!(
        core_a
            .send(
                3,
                CoreCommand::SendFile {
                    ticket: ticket_b.clone(),
                    source_path: src_file.clone()
                }
            )
            .await
            .accepted
    );
    let _ = wait_offer_id(&mut ev_b).await;
    assert!(
        matches!(wait_terminal(&mut ev_b).await, TransferState::Rejected { ref reason } if reason == "TimedOut")
    );

    // 3. Same-size replacement file while awaiting consent -> SourceMutated on Accept!
    assert!(
        core_a
            .send(
                4,
                CoreCommand::SendFile {
                    ticket: ticket_b,
                    source_path: src_file.clone()
                }
            )
            .await
            .accepted
    );
    let lid_swap = wait_offer_id(&mut ev_b).await;
    let alt = src_dir.path().join("evil.tmp");
    std::fs::write(&alt, b"REPLACED-16-BYTE").unwrap();
    std::fs::rename(&alt, &src_file).unwrap();
    assert!(
        core_b
            .send(
                5,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid_swap,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let term_b = wait_terminal(&mut ev_b).await;
    assert!(
        matches!(term_b, TransferState::Cancelled { ref reason } if reason.contains("SourceMutated")),
        "expected SourceMutated on receiver, got {term_b:?}"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(std::fs::read_dir(recv_dir.path()).unwrap().count(), 0);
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
