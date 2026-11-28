use std::sync::Arc;
use std::time::Duration;

use dropsite_core::wire::{
    read_cbor_frame, read_stream_kind, run_identity_handshake_with_caps, write_cbor_frame,
    write_stream_kind,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, TransferBudgetConfig, TransferState,
    start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, ErrorCode, HandshakeRole, MAX_CONTROL_FRAME_BYTES,
    MAX_TRANSFER_DATA_HEADER_BYTES, PROTOCOL_VERSION_V1, STREAM_KIND_TRANSFER_CONTROL,
    STREAM_KIND_TRANSFER_DATA, TransferAccept, TransferDataHeader, TransferId, TransferMessage,
    TransferOffer, TransferPrepareProgress, TransferReady, TransferStart,
    transfer_offer_commitment,
};
use dropsite_transfers::{STAGING_COORD_LOCK_NAME, STAGING_DIR_NAME};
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
async fn test_tampered_bao_stream_and_prepare_progress_flood_rejected() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("hostile-trusted").unwrap();
    let id_b = LocalIdentity::generate("receiver").unwrap();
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
    let ticket = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket).await.unwrap();
    let v = run_identity_handshake_with_caps(
        &conn,
        ep.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        true,
    )
    .await
    .unwrap();

    // 1. Tampered Bao payload over real QUIC uni stream -> IntegrityFailed, zero file, clean staging!
    let tid1 = TransferId([0x41; 16]);
    let payload = vec![0x5Au8; 32 * 1024];
    let root = [0xABu8; 32];
    let offer1 = TransferOffer {
        version: PROTOCOL_VERSION_V1,
        transfer_id: tid1,
        file_name: "corrupt.bin".into(),
        total_bytes: payload.len() as u64,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let comm1 = transfer_offer_commitment(&v.h_id, &offer1).unwrap();
    let (mut s1, mut r1) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s1, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s1,
        &TransferMessage::Offer(offer1),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let lid1 = wait_offer_id(&mut ev_b).await;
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
    assert!(matches!(
        read_cbor_frame::<TransferMessage>(&mut r1, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap(),
        TransferMessage::Accept(_)
    ));
    write_cbor_frame(
        &mut s1,
        &TransferMessage::Ready(TransferReady {
            transfer_id: tid1,
            offer_commitment: comm1,
            bao_root: root,
            total_bytes: payload.len() as u64,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    assert!(matches!(
        read_cbor_frame::<TransferMessage>(&mut r1, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap(),
        TransferMessage::Start(_)
    ));

    let mut uni = conn.open_uni().await.unwrap();
    write_stream_kind(&mut uni, STREAM_KIND_TRANSFER_DATA)
        .await
        .unwrap();
    write_cbor_frame(
        &mut uni,
        &TransferDataHeader {
            version: PROTOCOL_VERSION_V1,
            transfer_id: tid1,
        },
        MAX_TRANSFER_DATA_HEADER_BYTES,
    )
    .await
    .unwrap();
    // Send garbage bytes instead of valid Bao-encoded blocks -> immediate hash failure.
    let _ = uni.write_all(&vec![0xFFu8; 32 * 1024]).await;
    let _ = uni.finish();

    let term1 = wait_terminal(&mut ev_b).await;
    assert!(
        matches!(term1, TransferState::Failed { ref reason } if reason.contains("IntegrityFailed")),
        "got {term1:?}"
    );
    assert!(!recv_dir.path().join("corrupt.bin").exists());
    assert_eq!(
        std::fs::read_dir(recv_dir.path().join(STAGING_DIR_NAME))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
            .count(),
        0
    );

    // 2. Hostile PrepareProgress flood (4 frames in < 10ms) -> ProtocolViolation!
    let tid2 = TransferId([0x42; 16]);
    let offer2 = TransferOffer {
        version: PROTOCOL_VERSION_V1,
        transfer_id: tid2,
        file_name: "flood.bin".into(),
        total_bytes: 10 * 1024 * 1024,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let (mut s2, mut r2) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s2, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s2,
        &TransferMessage::Offer(offer2),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let lid2 = wait_offer_id(&mut ev_b).await;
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
    assert!(matches!(
        read_cbor_frame::<TransferMessage>(&mut r2, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap(),
        TransferMessage::Accept(_)
    ));
    for step in 1..=4u64 {
        let _ = write_cbor_frame(
            &mut s2,
            &TransferMessage::PrepareProgress(TransferPrepareProgress {
                transfer_id: tid2,
                hashed_bytes: step * 64 * 1024,
            }),
            MAX_CONTROL_FRAME_BYTES,
        )
        .await;
    }
    let err_rep: TransferMessage = read_cbor_frame(&mut r2, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(matches!(err_rep, TransferMessage::Error(e) if e.code == ErrorCode::ProtocolViolation));
    let term2 = wait_terminal(&mut ev_b).await;
    assert!(matches!(term2, TransferState::Failed { ref reason } if reason.contains("rate limit")));

    ep.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_lost_complete_yields_completion_uncertain_and_midstream_cancel_cleans_up() {
    let src_dir = tempfile::tempdir().unwrap();
    let src_file = src_dir.path().join("fin_drop.bin");
    std::fs::write(&src_file, vec![0x33u8; 64 * 1024]).unwrap();

    let id_s = LocalIdentity::generate("sender").unwrap();
    let id_r = LocalIdentity::generate("drop-receiver").unwrap();
    let (trust_s, trust_r) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_s, &trust_s, &id_r, &trust_r);

    // 1. Custom receiver drains full payload stream to EOF then closes WITHOUT sending TransferComplete!
    let ep_r = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let ticket_r = ep_r.connection_ticket().unwrap().encode_string().unwrap();
    let r_task = tokio::spawn({
        let ep = ep_r.clone();
        async move {
            let conn = ep.accept().await.unwrap().unwrap();
            run_identity_handshake_with_caps(
                &conn,
                ep.local_principal(),
                &id_r,
                HandshakeRole::Responder,
                true,
            )
            .await
            .unwrap();
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            assert_eq!(
                read_stream_kind(&mut r).await.unwrap(),
                STREAM_KIND_TRANSFER_CONTROL
            );
            let TransferMessage::Offer(o) = read_cbor_frame(&mut r, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap()
            else {
                panic!()
            };
            write_cbor_frame(
                &mut s,
                &TransferMessage::Accept(TransferAccept {
                    transfer_id: o.transfer_id,
                }),
                MAX_CONTROL_FRAME_BYTES,
            )
            .await
            .unwrap();
            let TransferMessage::Ready(_) = read_cbor_frame(&mut r, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap()
            else {
                panic!()
            };
            write_cbor_frame(
                &mut s,
                &TransferMessage::Start(TransferStart {
                    transfer_id: o.transfer_id,
                }),
                MAX_CONTROL_FRAME_BYTES,
            )
            .await
            .unwrap();
            let mut uni = conn.accept_uni().await.unwrap();
            assert_eq!(
                read_stream_kind(&mut uni).await.unwrap(),
                STREAM_KIND_TRANSFER_DATA
            );
            let _: TransferDataHeader = read_cbor_frame(&mut uni, MAX_TRANSFER_DATA_HEADER_BYTES)
                .await
                .unwrap();
            let mut buf = [0u8; 8192];
            while let Ok(Some(n)) = uni.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            // Drop link AFTER sender FIN without ever sending TransferComplete!
            conn.close(0, b"simulated-power-loss");
        }
    });

    let core_s = start_core_with_config(
        id_s,
        trust_s,
        CoreConfig {
            transport: loopback_cfg(),
            finalize_ack_timeout: Duration::from_secs(2),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut ev_s = core_s.subscribe();
    assert!(
        core_s
            .send(
                1,
                CoreCommand::SendFile {
                    ticket: ticket_r,
                    source_path: src_file
                }
            )
            .await
            .accepted
    );
    let term = wait_terminal(&mut ev_s).await;
    assert!(
        matches!(term, TransferState::CompletionUncertain { .. }),
        "link loss after FIN before TransferComplete MUST be CompletionUncertain, got {term:?}"
    );
    let _ = r_task.await;
    ep_r.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_s.budget_snapshot(), BudgetSnapshot::default());
    core_s.shutdown().await;

    // 2. Mid-stream cancel on a 16 MiB transfer cleans up staging with zero finalized file!
    let recv_dir = tempfile::tempdir().unwrap();
    let big_file = src_dir.path().join("midcancel_16m.bin");
    std::fs::write(&big_file, vec![0x77u8; 16 * 1024 * 1024]).unwrap();
    let id_a = LocalIdentity::generate("mid-sender").unwrap();
    let id_b = LocalIdentity::generate("mid-receiver").unwrap();
    let (ta, tb) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &ta, &id_b, &tb);
    let core_a = start_core_with_config(
        id_a,
        ta,
        CoreConfig {
            transport: loopback_cfg(),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let core_b = start_core_with_config(
        id_b,
        tb,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
    let tb_ticket = core_b.snapshot().connection_ticket;
    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFile {
                    ticket: tb_ticket,
                    source_path: big_file
                }
            )
            .await
            .accepted
    );
    let lid_b = wait_offer_id(&mut ev_b).await;
    assert!(
        core_b
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid_b,
                    accept: true
                }
            )
            .await
            .accepted
    );
    // Wait until Streaming starts on receiver, then immediately cancel!
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(CoreEvent::TransferStateChanged {
                local_id,
                state: TransferState::Streaming,
                ..
            }) = ev_b.recv().await
                && local_id == lid_b
            {
                return;
            }
        }
    })
    .await
    .unwrap();
    assert!(
        core_b
            .send(3, CoreCommand::CancelTransfer { local_id: lid_b })
            .await
            .accepted
    );
    let term_b = wait_terminal(&mut ev_b).await;
    let term_a = wait_terminal(&mut ev_a).await;
    assert!(
        matches!(
            term_b,
            TransferState::Cancelled { .. } | TransferState::Completed { .. }
        ),
        "got {term_b:?}"
    );
    assert!(
        matches!(
            term_a,
            TransferState::Cancelled { .. }
                | TransferState::Completed { .. }
                | TransferState::CompletionUncertain { .. }
        ),
        "got {term_a:?}"
    );
    if matches!(term_b, TransferState::Cancelled { .. }) {
        assert!(!recv_dir.path().join("midcancel_16m.bin").exists());
    }
    let stg = recv_dir.path().join(STAGING_DIR_NAME);
    if stg.exists() {
        assert_eq!(
            std::fs::read_dir(&stg)
                .unwrap()
                .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
                .count(),
            0
        );
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_a.shutdown().await;
    core_b.shutdown().await;
}

async fn wait_offer_id(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> u64 {
    tokio::time::timeout(Duration::from_secs(5), async {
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
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(CoreEvent::TransferTerminal { state, .. }) = rx.recv().await {
                return state;
            }
        }
    })
    .await
    .expect("timed out waiting for TransferTerminal")
}
