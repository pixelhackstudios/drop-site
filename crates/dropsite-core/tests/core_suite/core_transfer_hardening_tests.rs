use std::sync::Arc;
use std::time::Duration;

use dropsite_core::wire::{run_identity_handshake_with_caps, write_cbor_frame, write_stream_kind};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, MAX_RETAINED_TERMINAL_TRANSFERS, TransferBudgetConfig,
    start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    HandshakeRole, MAX_TRANSFER_DATA_HEADER_BYTES, PROTOCOL_VERSION_V1,
    STREAM_KIND_TRANSFER_CONTROL, STREAM_KIND_TRANSFER_DATA, TransferDataHeader, TransferId,
};
use dropsite_transport::{ConnectionTicket, InterfacePolicy, IrohEndpoint, LanTransportConfig};
use tokio::sync::broadcast::error::TryRecvError;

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
async fn test_stream_admission_connection_budget_and_outbound_deadline() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("flooder").unwrap();
    let id_b = LocalIdentity::generate("victim").unwrap();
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
            stream_setup_timeout: Duration::from_millis(250),
            transfer_offer_timeout: Duration::from_millis(250),
            transfer_budgets: TransferBudgetConfig {
                max_connections: 1,
                max_pre_offer_streams: 2,
                max_pre_offer_streams_per_peer: 2,
                min_free_space_bytes: 1024,
                ..TransferBudgetConfig::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let ticket_b = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    // 1. Single QUIC connection flooding 6 stalled pre-offer streams -> bounded at <= 2!
    let ep1 = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn1 = ep1.connect_ticket(&ticket_b).await.unwrap();
    run_identity_handshake_with_caps(
        &conn1,
        ep1.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        true,
    )
    .await
    .unwrap();

    let mut held = Vec::new();
    for _ in 0..6 {
        let (mut s, r) = conn1.open_bi().await.unwrap();
        let _ = write_stream_kind(&mut s, STREAM_KIND_TRANSFER_CONTROL).await;
        held.push((s, r));
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(core_b.budget_snapshot().active_pre_offer_streams <= 2);

    // 2. Second concurrent connection refused before handshake (max_connections = 1).
    let ep2 = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let second =
        tokio::time::timeout(Duration::from_millis(600), ep2.connect_ticket(&ticket_b)).await;
    assert!(matches!(second, Err(_) | Ok(Err(_))));

    drop(held);
    ep1.close().await;
    ep2.close().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;

    // 3. Outbound handshake deadline: stalled responder accepts QUIC but never answers handshake.
    let stalled_ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let stalled_ticket = stalled_ep
        .connection_ticket()
        .unwrap()
        .encode_string()
        .unwrap();
    let accept_task = tokio::spawn({
        let ep = stalled_ep.clone();
        async move {
            let _conn = ep.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let core_client = start_core_with_config(
        LocalIdentity::generate("client").unwrap(),
        Arc::new(FileTrustStore::ephemeral()),
        CoreConfig {
            transport: loopback_cfg(),
            handshake_timeout: Duration::from_millis(250),
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let res = core_client
        .send(
            1,
            CoreCommand::PingTrustedPeer {
                ticket: stalled_ticket,
                seq: 1,
            },
        )
        .await;
    assert!(
        !res.accepted && res.message.contains("timed out"),
        "unexpected: {}",
        res.message
    );
    assert_eq!(core_client.budget_snapshot(), BudgetSnapshot::default());

    accept_task.abort();
    stalled_ep.close().await;
    core_client.shutdown().await;
}

#[tokio::test]
async fn test_unsolicited_data_stream_rejected_and_terminal_history_gap_detected() {
    let recv_dir = tempfile::tempdir().unwrap();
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

    // 1. Hostile trusted peer sends unsolicited STREAM_KIND_TRANSFER_DATA without consent.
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
    let mut uni = conn.open_uni().await.unwrap();
    write_stream_kind(&mut uni, STREAM_KIND_TRANSFER_DATA)
        .await
        .unwrap();
    write_cbor_frame(
        &mut uni,
        &TransferDataHeader {
            version: PROTOCOL_VERSION_V1,
            transfer_id: TransferId([0xEE; 16]),
        },
        MAX_TRANSFER_DATA_HEADER_BYTES,
    )
    .await
    .unwrap();
    // Keep the stream open (no FIN) while writing unsolicited payload bytes: per RFC 9000 §3.5
    // (`noq-proto` `Recv::stop`), a receiver only transmits `STOP_SENDING` while in `Recv` state
    // (before FIN moves the stream to `DataRecvd`). Leaving FIN unsent deterministically proves
    // `handle_inbound_transfer_data` immediately stops the unsolicited stream with code 3.
    let _ = uni.write_all(b"unsolicited-payload-bytes").await;
    let ack = tokio::time::timeout(Duration::from_secs(2), uni.wait_acknowledged()).await;
    assert!(
        matches!(&ack, Ok(Err(e)) if e.to_string().contains("code 3")),
        "unsolicited data stream must be stopped with code 3, got: {ack:?}"
    );
    assert_eq!(std::fs::read_dir(recv_dir.path()).unwrap().count(), 0);
    ep.close().await;
    core_b.shutdown().await;

    // 2. Bounded terminal history (64 cap) + explicit gap detection across 70 terminal outcomes.
    let src_dir = tempfile::tempdir().unwrap();
    let f = src_dir.path().join("tiny.txt");
    std::fs::write(&f, b"x").unwrap();

    let core_no_cap = start_core_with_config(
        LocalIdentity::generate("no-cap").unwrap(),
        Arc::new(FileTrustStore::ephemeral()),
        CoreConfig {
            transport: loopback_cfg(),
            advertise_single_file_transfer: false,
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let id_sender = LocalIdentity::generate("hist-sender").unwrap();
    let trust_sender = Arc::new(FileTrustStore::ephemeral());
    trust_sender
        .trust_device(TrustedDeviceRecord {
            device_id: core_no_cap.snapshot().device_id,
            user_id: core_no_cap.snapshot().user_id,
            device_label: "no-cap".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let core_s = start_core_with_config(
        id_sender,
        trust_sender,
        CoreConfig {
            transport: loopback_cfg(),
            advertise_single_file_transfer: true,
            transfer_budgets: TransferBudgetConfig {
                max_connections: 64,
                max_open_files: 64,
                min_free_space_bytes: 1024,
                ..TransferBudgetConfig::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut lagged_rx = core_s.subscribe();
    let no_cap_ticket = core_no_cap.snapshot().connection_ticket;

    for i in 0..70u64 {
        assert!(
            core_s
                .send(
                    i + 1,
                    CoreCommand::SendFile {
                        ticket: no_cap_ticket.clone(),
                        source_path: f.clone()
                    }
                )
                .await
                .accepted
        );
        let target = i + 1;
        tokio::time::timeout(Duration::from_secs(3), async {
            while core_s.snapshot().latest_terminal_seq < target {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    let mut saw_lag = false;
    for _ in 0..300 {
        match lagged_rx.try_recv() {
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
        "expected subscriber lag over 70 terminal transfer transitions"
    );

    let snap = core_s.snapshot();
    assert_eq!(snap.latest_terminal_seq, 70);
    assert_eq!(
        snap.terminal_transfers.len(),
        MAX_RETAINED_TERMINAL_TRANSFERS
    );
    assert_eq!(snap.evicted_terminal_count, 6);
    assert_eq!(snap.oldest_retained_terminal_seq, Some(7));
    assert_eq!(snap.terminal_gap_since(0), 6);
    assert_eq!(snap.terminal_gap_since(6), 0);

    core_s.shutdown().await;
    core_no_cap.shutdown().await;
}
