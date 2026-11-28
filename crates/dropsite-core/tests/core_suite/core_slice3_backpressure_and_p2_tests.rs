use std::fs;
use std::sync::Arc;
use std::time::Duration;

use dropsite_core::folder_wire::{FolderControlFrameReader, FolderControlFrameWriter};
use dropsite_core::wire::{
    HandshakePolicy, read_stream_kind, run_identity_handshake_with_policy, write_cbor_frame,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, TransferBudgetConfig, TransferState,
    start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    ErrorCode, FolderAccept, FolderErrorFrame, FolderMessage, FolderStart, HandshakeRole,
    MAX_CONTROL_FRAME_BYTES, STREAM_KIND_FOLDER_CONTROL,
};
use dropsite_transfers::{FolderSendProgress, ResourceBudgetManager};
use dropsite_transport::{InterfacePolicy, IrohEndpoint, LanTransportConfig};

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

async fn wait_terminal(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> TransferState {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(CoreEvent::TransferTerminal { state, .. }) = rx.recv().await {
                return state;
            }
        }
    })
    .await
    .expect("terminal timeout")
}

/// Build a folder with long valid relative paths (~6,000 files, ~2.8 MiB canonical manifest -> ~60
/// chunks of 48 KiB) that reliably fills QUIC stream flow-control buffers when a peer stops reading.
fn create_large_manifest_folder(base: &std::path::Path) -> std::path::PathBuf {
    let root = base.join("bp_manifest_folder");
    let seg_a = "dir_segment_alpha_".to_owned() + &"a".repeat(120);
    let seg_b = "dir_segment_beta_".to_owned() + &"b".repeat(120);
    for d in 0..30u32 {
        let dir = root
            .join(format!("{seg_a}_{d:02}"))
            .join(format!("{seg_b}_{d:02}"));
        fs::create_dir_all(&dir).unwrap();
        for f in 0..200u32 {
            fs::write(
                dir.join(format!(
                    "payload_entry_name_{d:02}_{f:04}_{}.dat",
                    "x".repeat(100)
                )),
                b"z",
            )
            .unwrap();
        }
    }
    root
}

/// P1-05: Under genuine QUIC stream write backpressure during manifest transmission, interrupting
/// the sender via (a) remote protocol error, (b) local cancel, or (c) write timeout MUST reset the
/// stream cleanly and NEVER interleave a second CBOR frame onto a partially written frame.
#[tokio::test]
async fn test_p1_05_interrupted_manifest_write_under_backpressure_never_corrupts_framing() {
    let src_root = tempfile::tempdir().unwrap();
    let folder = create_large_manifest_folder(src_root.path());

    for mode in ["remote_proto_error", "local_cancel", "write_timeout"] {
        let id_a = LocalIdentity::generate(&format!("p105-a-{mode}")).unwrap();
        let id_b = LocalIdentity::generate(&format!("p105-b-{mode}")).unwrap();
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
                transfer_idle_timeout: if mode == "write_timeout" {
                    Duration::from_millis(400)
                } else {
                    Duration::from_secs(10)
                },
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

        let ep_b = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
        let ticket_b = ep_b.connection_ticket().unwrap().encode_string().unwrap();
        let (chunk0_tx, chunk0_rx) = tokio::sync::oneshot::channel::<()>();

        let peer_task = tokio::spawn({
            let ep = ep_b.clone();
            let id = id_b;
            async move {
                let conn = tokio::time::timeout(Duration::from_secs(15), async {
                    ep.accept_incoming().await.unwrap().accept().await.unwrap()
                })
                .await
                .expect("accept timeout");
                let _v = run_identity_handshake_with_policy(
                    &conn,
                    ep.local_principal(),
                    &id,
                    HandshakeRole::Responder,
                    HandshakePolicy::v2(true),
                )
                .await
                .unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                assert_eq!(
                    read_stream_kind(&mut recv).await.unwrap(),
                    STREAM_KIND_FOLDER_CONTROL
                );
                let r_mgr = ResourceBudgetManager::new(TransferBudgetConfig::default());
                let mut reader =
                    FolderControlFrameReader::new(recv, MAX_CONTROL_FRAME_BYTES, r_mgr);
                let offer_f = reader
                    .next_frame_with_timeout(Duration::from_secs(10))
                    .await
                    .unwrap();
                let FolderMessage::Offer(offer) = offer_f.msg else {
                    panic!("expected FolderOffer");
                };
                assert!(
                    offer.manifest_bytes > 2 * 1024 * 1024,
                    "manifest must exceed QUIC window: {}",
                    offer.manifest_bytes
                );
                write_cbor_frame(
                    &mut send,
                    &FolderMessage::Accept(FolderAccept {
                        transfer_id: offer.transfer_id,
                    }),
                    MAX_CONTROL_FRAME_BYTES,
                )
                .await
                .unwrap();

                // Read 1 chunk then STOP reading `0x06` so sender hits genuine QUIC backpressure!
                let first = reader
                    .next_frame_with_timeout(Duration::from_secs(5))
                    .await
                    .unwrap();
                assert!(matches!(first.msg, FolderMessage::ManifestChunk(c) if c.seq == 0));
                let _ = chunk0_tx.send(());

                match mode {
                    "remote_proto_error" => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        let _ = write_cbor_frame(
                            &mut send,
                            &FolderMessage::Start(FolderStart {
                                transfer_id: offer.transfer_id,
                                offer_commitment: [0u8; 32],
                            }),
                            MAX_CONTROL_FRAME_BYTES,
                        )
                        .await;
                        tokio::time::sleep(Duration::from_millis(120)).await;
                    }
                    "local_cancel" => {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                    "write_timeout" => {
                        // Stay stalled strictly longer than sender's 400ms write timeout!
                        tokio::time::sleep(Duration::from_millis(750)).await;
                    }
                    _ => unreachable!(),
                }

                // Drain `0x06`: EVERY readable frame before reset/EOF MUST be valid canonical CBOR!
                let mut expected_seq = 1u64;
                loop {
                    match reader.next_frame_with_timeout(Duration::from_secs(2)).await {
                        Ok(f) => match f.msg {
                            FolderMessage::ManifestChunk(c) => {
                                assert_eq!(c.seq, expected_seq, "{mode}: chunk seq out of order");
                                expected_seq += 1;
                            }
                            FolderMessage::Error(_) | FolderMessage::Cancel(_) => break,
                            other => panic!("{mode}: unexpected frame: {other:?}"),
                        },
                        Err(dropsite_core::CoreError::Protocol(p)) => {
                            panic!("{mode}: CORRUPTED CBOR FRAMING DETECTED on 0x06: {p}");
                        }
                        Err(_) => break, // clean stream reset or EOF
                    }
                }
            }
        });

        assert!(
            core_a
                .send(
                    1,
                    CoreCommand::SendFolder {
                        ticket: ticket_b,
                        source_path: folder.clone()
                    }
                )
                .await
                .accepted
        );
        chunk0_rx.await.expect("peer should receive chunk 0");
        if mode == "local_cancel" {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let lid = *core_a.snapshot().active_transfers.keys().next().unwrap();
            assert!(
                core_a
                    .send(2, CoreCommand::CancelTransfer { local_id: lid })
                    .await
                    .accepted
            );
        }

        let term_a = wait_terminal(&mut ev_a).await;
        peer_task.await.unwrap();
        match mode {
            "local_cancel" => assert!(
                matches!(term_a, TransferState::Cancelled { .. }),
                "got {term_a:?}"
            ),
            _ => assert!(
                matches!(term_a, TransferState::Failed { .. }),
                "{mode}: got {term_a:?}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
        ep_b.close().await;
        core_a.shutdown().await;
    }

    // Direct unit check: once a FolderControlFrameWriter write is interrupted mid-flight,
    // `write_terminal_and_finish` MUST reset the stream instead of writing a second frame.
    let ep1 = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let ep2 = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let t2 = ep2.connection_ticket().unwrap();
    let acc = tokio::spawn({
        let e = ep2.clone();
        async move { e.accept_incoming().await.unwrap().accept().await.unwrap() }
    });
    let c1 = ep1.connect_ticket(&t2).await.unwrap();
    let c2 = acc.await.unwrap();
    let (s1, _) = c1.open_bi().await.unwrap();
    let mut writer = FolderControlFrameWriter::new(s1, MAX_CONTROL_FRAME_BYTES);
    let big = vec![0xAAu8; 3 * 1024 * 1024]; // exceeds QUIC stream receive window
    let err = writer
        .write_raw_frame(&big, Duration::from_millis(120))
        .await
        .unwrap_err();
    assert!(matches!(err, dropsite_core::CoreError::TimedOut(_)));
    assert!(writer.is_poisoned());
    writer
        .write_terminal_and_finish(
            &FolderMessage::Error(FolderErrorFrame {
                transfer_id: None,
                code: ErrorCode::ProtocolViolation,
                detail: "must-not-corrupt".into(),
            }),
            Duration::from_secs(1),
        )
        .await;
    let (_, mut r2) = c2.accept_bi().await.unwrap();
    let mut drain = vec![0u8; 65536];
    let mut saw_reset = false;
    loop {
        match r2.read(&mut drain).await {
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => {
                saw_reset = true;
                break;
            }
        }
    }
    assert!(
        saw_reset,
        "poisoned FolderControlFrameWriter must reset stream on interruption"
    );
    ep1.close().await;
    ep2.close().await;
}

/// P2-3 & P2-4: Verify `FolderSendProgress` seqlock yields strictly coherent `(entry_index, bytes)`
/// snapshots under heavy concurrent updates, and end-to-end Core folder transfers populate distinct
/// phase-specific `TransferView` progress counters without overloading `bytes_prepared`.
#[tokio::test]
async fn test_p2_3_seqlock_prep_coherence_and_p2_4_phase_specific_progress_fields() {
    let prog = FolderSendProgress::default();
    let reader = prog.clone_handles();
    let writer_handle = std::thread::spawn(move || {
        for i in 1..=200_000u64 {
            prog.publish_prep(i, i * 1000);
        }
    });
    let mut observations = 0u64;
    while !writer_handle.is_finished() {
        if let Some((idx, bytes)) = reader.snapshot_prep() {
            assert_eq!(bytes, idx * 1000, "TORN READ: idx={idx} bytes={bytes}");
            observations += 1;
        }
    }
    writer_handle.join().unwrap();
    assert_eq!(reader.snapshot_prep(), Some((200_000, 200_000_000)));
    assert!(observations > 0);

    let src_root = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let folder = src_root.path().join("phase_fields_dir");
    fs::create_dir_all(folder.join("a/b/c")).unwrap();
    fs::write(folder.join("a/b/c/payload.bin"), vec![0x7Au8; 256 * 1024]).unwrap();

    let id_a = LocalIdentity::generate("p24-a").unwrap();
    let id_b = LocalIdentity::generate("p24-b").unwrap();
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

    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFolder {
                    ticket: core_b.snapshot().connection_ticket,
                    source_path: folder
                }
            )
            .await
            .accepted
    );
    let lid_b = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(CoreEvent::TransferOfferReceived { local_id, .. }) = ev_b.recv().await {
                return local_id;
            }
        }
    })
    .await
    .unwrap();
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
    assert!(matches!(
        wait_terminal(&mut ev_a).await,
        TransferState::Completed { .. }
    ));
    assert!(matches!(
        wait_terminal(&mut ev_b).await,
        TransferState::Completed { .. }
    ));

    let snap_a = core_a.snapshot();
    let snap_b = core_b.snapshot();
    let va = &snap_a.terminal_transfers.back().unwrap().view;
    let vb = &snap_b.terminal_transfers.back().unwrap().view;
    assert_eq!(va.manifest_bytes_transferred, va.manifest_bytes.unwrap());
    assert_eq!(vb.manifest_bytes_transferred, vb.manifest_bytes.unwrap());
    assert_eq!(vb.dirs_staged, 3);
    assert_eq!(vb.dirs_synced, 4);
    assert_eq!(
        va.bytes_prepared, 0,
        "manifest bytes must not pollute bytes_prepared"
    );
    assert_eq!(
        vb.bytes_prepared, 0,
        "manifest bytes must not pollute bytes_prepared"
    );
    assert_eq!(va.bytes_transferred, 256 * 1024);
    assert_eq!(vb.bytes_transferred, 256 * 1024);

    core_a.shutdown().await;
    core_b.shutdown().await;
}
