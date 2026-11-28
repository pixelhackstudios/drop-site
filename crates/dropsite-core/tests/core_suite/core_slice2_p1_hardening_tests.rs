use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use dropsite_core::wire::{
    read_cbor_frame, read_stream_kind, run_identity_handshake_with_caps, write_cbor_frame,
    write_stream_kind,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, DurabilityLevel, FinalizeFaultHooks,
    TransferBudgetConfig, TransferState, start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, HandshakeRole, MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V1,
    STREAM_KIND_TRANSFER_CONTROL, STREAM_KIND_TRANSFER_DATA, TransferAccept, TransferCancel,
    TransferCancelReason, TransferDataHeader, TransferId, TransferMessage, TransferOffer,
    TransferReady, TransferStart, transfer_offer_commitment,
};
use dropsite_transfers::{
    ConfinedReceiveRoot, FinalizeOutcome, ResourceBudgetManager, STAGING_COORD_LOCK_NAME,
    STAGING_DIR_NAME, finalize_transfer_durable_with_hooks, stream_blake3_file,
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
    for (dst, peer) in [(ta, b), (tb, a)] {
        dst.trust_device(TrustedDeviceRecord {
            device_id: peer.device_id(),
            user_id: peer.user_id(),
            device_label: peer.certificate().device_label.clone(),
            trusted_at_unix: 1,
        })
        .unwrap();
    }
}

fn blake3_bytes(data: &[u8]) -> [u8; 32] {
    let mut tmp = tempfile::tempfile().unwrap();
    tmp.write_all(data).unwrap();
    stream_blake3_file(&mut tmp).unwrap().1
}

async fn run_p1_12_case(hooks: FinalizeFaultHooks, action: &str, expect_completed: bool) {
    let (src_dir, recv_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let external = matches!(action, "external_revoke" | "external_revoke_streaming");
    let streaming = action == "external_revoke_streaming";
    let payload_bytes = if streaming {
        2 * 1024 * 1024
    } else {
        128 * 1024
    };
    let payload: Vec<u8> = (0..payload_bytes)
        .map(|i| ((i * 31 + 5) & 0xFF) as u8)
        .collect();
    let src_file = src_dir.path().join("fin_case.bin");
    std::fs::write(&src_file, &payload).unwrap();

    let (id_a, id_b) = (
        LocalIdentity::generate("alice").unwrap(),
        LocalIdentity::generate("bob").unwrap(),
    );
    let profile = tempfile::tempdir().unwrap();
    let trust_path = profile.path().join("trust.cbor");
    let trust_a = Arc::new(FileTrustStore::ephemeral());
    let trust_b = Arc::new(if external {
        FileTrustStore::open(&trust_path).unwrap()
    } else {
        FileTrustStore::ephemeral()
    });
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);
    let peer_a_id = id_a.device_id();

    let cfg_a = CoreConfig {
        transport: loopback_cfg(),
        transfer_budgets: TransferBudgetConfig {
            min_free_space_bytes: 1024,
            ..Default::default()
        },
        ..CoreConfig::default()
    };
    let cfg_b = CoreConfig {
        receive_dir: Some(recv_dir.path().to_path_buf()),
        finalize_fault_hooks: hooks,
        stream_io_fault_hooks: dropsite_transfers::StreamIoFaultHooks {
            write_delay_ms: if streaming { 300 } else { 0 },
            ..Default::default()
        },
        ..cfg_a.clone()
    };
    let core_a = start_core_with_config(id_a, trust_a, cfg_a).await.unwrap();
    let core_b = start_core_with_config(id_b, trust_b, cfg_b).await.unwrap();
    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
    let ticket_b = core_b.snapshot().connection_ticket;

    let res = core_a
        .send(
            1,
            CoreCommand::SendFile {
                ticket: ticket_b,
                source_path: src_file,
            },
        )
        .await;
    assert!(res.accepted);
    let lid_a: u64 = res
        .message
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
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
    wait_state(&mut ev_b, |state| {
        if streaming {
            matches!(state, TransferState::Streaming)
        } else {
            matches!(state, TransferState::Finalizing)
        }
    })
    .await;

    // Verify the command dispatcher stays responsive during transfer I/O.
    let dummy_id = LocalIdentity::generate("unrelated").unwrap().device_id();
    let t_cmd = Instant::now();
    let _ = core_b
        .send(
            99,
            CoreCommand::RevokeTrust {
                device_id: dummy_id,
            },
        )
        .await;
    assert!(
        t_cmd.elapsed() < Duration::from_millis(120),
        "Core dispatcher stalled during finalization"
    );

    let mut external_revoked_at = None;
    match action {
        "external_revoke" | "external_revoke_streaming" => {
            let other_store = FileTrustStore::open(&trust_path).unwrap();
            assert!(other_store.revoke_device(&peer_a_id).unwrap());
            external_revoked_at = Some(Instant::now());
        }
        "remote_cancel" => {
            assert!(
                core_a
                    .send(3, CoreCommand::CancelTransfer { local_id: lid_a })
                    .await
                    .accepted
            );
        }
        "local_cancel" => {
            assert!(
                core_b
                    .send(3, CoreCommand::CancelTransfer { local_id: lid_b })
                    .await
                    .accepted
            );
        }
        "revoke_trust" => {
            assert!(
                core_b
                    .send(
                        3,
                        CoreCommand::RevokeTrust {
                            device_id: peer_a_id
                        }
                    )
                    .await
                    .accepted
            );
        }
        "post_commit_cancel" => {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !recv_dir.path().join("fin_case.bin").exists() {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for post-commit rename"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(
                core_b
                    .send(3, CoreCommand::CancelTransfer { local_id: lid_b })
                    .await
                    .accepted
            );
        }
        other => panic!("unknown action {other}"),
    }

    let term_b = wait_terminal(&mut ev_b).await;
    if let Some(revoked_at) = external_revoked_at {
        eprintln!("{action} to receiver terminal: {:?}", revoked_at.elapsed());
    }
    let term_a = wait_terminal(&mut ev_a).await;
    if expect_completed {
        let expected_dur = if cfg!(windows) {
            DurabilityLevel::FileFlushedDirectorySyncUnavailable
        } else {
            DurabilityLevel::FullDirectoryAndFileSync
        };
        assert_eq!(
            term_b,
            TransferState::Completed {
                final_name: "fin_case.bin".into(),
                durability: expected_dur
            }
        );
        let _ = term_a;
        assert_eq!(
            std::fs::read(recv_dir.path().join("fin_case.bin")).unwrap(),
            payload
        );
        let rec = core_b
            .snapshot()
            .terminal_transfers
            .into_iter()
            .find(|r| r.view.local_id == lid_b)
            .unwrap();
        assert_eq!(rec.view.durability, Some(expected_dur));
    } else {
        assert!(
            matches!(term_b, TransferState::Cancelled { .. }),
            "{action}: expected Cancelled, got {term_b:?}"
        );
        if external || action == "revoke_trust" {
            assert_eq!(
                term_b,
                TransferState::Cancelled {
                    reason: "TrustRevoked".into()
                }
            );
        }
        assert!(
            !recv_dir.path().join("fin_case.bin").exists(),
            "{action}: committed file despite pre-commit abort!"
        );
    }
    assert_eq!(
        std::fs::read_dir(recv_dir.path().join(STAGING_DIR_NAME))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
            .count(),
        0
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_a.shutdown().await;
    core_b.shutdown().await;
}

#[tokio::test]
async fn external_revocation_interrupts_single_file_streaming() {
    run_p1_12_case(
        FinalizeFaultHooks::default(),
        "external_revoke_streaming",
        false,
    )
    .await;
}

#[tokio::test]
async fn external_revocation_interrupts_single_file_before_publication() {
    run_p1_12_case(
        FinalizeFaultHooks {
            pre_rename_delay_ms: 1000,
            ..Default::default()
        },
        "external_revoke",
        false,
    )
    .await;
}

#[tokio::test]
async fn external_revocation_interrupts_accepted_file_preparation() {
    let profile = tempfile::tempdir().unwrap();
    let receive_dir = tempfile::tempdir().unwrap();
    let sender = LocalIdentity::generate("sender").unwrap();
    let receiver = LocalIdentity::generate("receiver").unwrap();
    let trust_path = profile.path().join("trust.cbor");
    let trust = Arc::new(FileTrustStore::open(&trust_path).unwrap());
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: sender.device_id(),
            user_id: sender.user_id(),
            device_label: "sender".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let core = start_core_with_config(
        receiver,
        trust,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(receive_dir.path().to_path_buf()),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut events = core.subscribe();
    let endpoint = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let ticket = ConnectionTicket::decode_string(&core.snapshot().connection_ticket).unwrap();
    let connection = endpoint.connect_ticket(&ticket).await.unwrap();
    let verified = run_identity_handshake_with_caps(
        &connection,
        endpoint.local_principal(),
        &sender,
        HandshakeRole::Initiator,
        true,
    )
    .await
    .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    write_stream_kind(&mut send, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    let transfer_id = TransferId([0xA5; 16]);
    let offer = TransferOffer {
        version: PROTOCOL_VERSION_V1,
        transfer_id,
        file_name: "preparing.bin".into(),
        total_bytes: 1024,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let _commitment = transfer_offer_commitment(&verified.h_id, &offer).unwrap();
    write_cbor_frame(
        &mut send,
        &TransferMessage::Offer(offer),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let local_id = wait_offer_id(&mut events).await;
    assert!(
        core.send(
            1,
            CoreCommand::RespondToTransferOffer {
                local_id,
                accept: true,
            },
        )
        .await
        .accepted
    );
    assert!(matches!(
        read_cbor_frame::<TransferMessage>(&mut recv, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap(),
        TransferMessage::Accept(_)
    ));
    wait_state(&mut events, |state| {
        matches!(state, TransferState::Preparing)
    })
    .await;
    let independent = FileTrustStore::open(&trust_path).unwrap();
    let start = Instant::now();
    assert!(independent.revoke_device(&sender.device_id()).unwrap());
    let terminal = wait_terminal(&mut events).await;
    let elapsed = start.elapsed();
    assert_eq!(
        terminal,
        TransferState::Cancelled {
            reason: "TrustRevoked".into()
        }
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "observation took {elapsed:?}"
    );
    assert!(!receive_dir.path().join("preparing.bin").exists());
    endpoint.close().await;
    core.shutdown().await;
}

#[tokio::test]
async fn test_p1_12_finalization_pre_commit_remote_local_revoke_and_post_commit_cancel() {
    let pre_delay = FinalizeFaultHooks {
        pre_rename_delay_ms: 450,
        ..Default::default()
    };
    run_p1_12_case(pre_delay, "remote_cancel", false).await;
    run_p1_12_case(pre_delay, "local_cancel", false).await;
    run_p1_12_case(pre_delay, "revoke_trust", false).await;
    let post_delay = FinalizeFaultHooks {
        post_rename_delay_ms: 400,
        ..Default::default()
    };
    run_p1_12_case(post_delay, "post_commit_cancel", true).await;
}

#[tokio::test]
async fn test_p1_11_startup_recovery_surfaces_errors_and_cleans_abandoned_staging() {
    let recv_dir = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(recv_dir.path()).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());

    let good_key = "aaaa1111bbbb2222cccc3333dddd4444";
    let good_data = b"valid-crash-recovered-file";
    let mut staged = root
        .create_staged_transfer(
            good_key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    staged.payload_file.write_all(good_data).unwrap();
    let out = finalize_transfer_durable_with_hooks(
        &root,
        staged,
        "good.bin",
        good_data.len() as u64,
        blake3_bytes(good_data),
        &AtomicBool::new(false),
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(
        out,
        FinalizeOutcome::FinalizedDurabilityUncertain { .. }
    ));

    let abandoned = recv_dir
        .path()
        .join(STAGING_DIR_NAME)
        .join("bbbb2222cccc3333dddd4444eeee5555");
    std::fs::create_dir_all(&abandoned).unwrap();
    std::fs::write(abandoned.join("payload.part"), b"abandoned").unwrap();

    let corrupt = recv_dir
        .path()
        .join(STAGING_DIR_NAME)
        .join("cccc3333dddd4444eeee5555ffff6666");
    std::fs::create_dir_all(&corrupt).unwrap();
    std::fs::write(corrupt.join("finalize.cbor"), vec![0xA5u8; 9000]).unwrap();
    drop(root);

    let core = start_core_with_config(
        LocalIdentity::generate("restarted").unwrap(),
        Arc::new(FileTrustStore::ephemeral()),
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let snap = core.snapshot();
    assert_eq!(
        snap.startup_recovery_errors.len(),
        1,
        "errors: {:?}",
        snap.startup_recovery_errors
    );
    assert!(
        !recv_dir
            .path()
            .join(STAGING_DIR_NAME)
            .join(good_key)
            .exists()
    );
    assert!(
        !abandoned.exists(),
        "abandoned pre-commit staging was not cleaned"
    );
    assert_eq!(
        std::fs::read(recv_dir.path().join("good.bin")).unwrap(),
        good_data
    );
    core.shutdown().await;
}

#[tokio::test]
async fn test_receiver_staging_keys_isolate_duplicate_sender_transfer_ids() {
    let recv_dir = tempfile::tempdir().unwrap();
    let (id_a1, id_a2, id_b) = (
        LocalIdentity::generate("sender-1").unwrap(),
        LocalIdentity::generate("sender-2").unwrap(),
        LocalIdentity::generate("receiver").unwrap(),
    );
    let trust_b = Arc::new(FileTrustStore::ephemeral());
    trust_pair(&id_a1, &FileTrustStore::ephemeral(), &id_b, &trust_b);
    trust_pair(&id_a2, &FileTrustStore::ephemeral(), &id_b, &trust_b);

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
    let ticket_b = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    // Two distinct trusted peers BOTH send the EXACT SAME wire TransferId([0x77; 16]) concurrently!
    // For payloads <= 16 KiB (one chunk group), Bao encoding has zero parent nodes (raw bytes == stream).
    let shared_tid = TransferId([0x77; 16]);
    let send_one = |id: LocalIdentity, ticket: ConnectionTicket, data: Vec<u8>| async move {
        let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
        let conn = ep.connect_ticket(&ticket).await.unwrap();
        let v = run_identity_handshake_with_caps(
            &conn,
            ep.local_principal(),
            &id,
            HandshakeRole::Initiator,
            true,
        )
        .await
        .unwrap();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        write_stream_kind(&mut s, STREAM_KIND_TRANSFER_CONTROL)
            .await
            .unwrap();
        let offer = TransferOffer {
            version: PROTOCOL_VERSION_V1,
            transfer_id: shared_tid,
            file_name: "dup.bin".into(),
            total_bytes: data.len() as u64,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        };
        let offer_commitment = transfer_offer_commitment(&v.h_id, &offer).unwrap();
        write_cbor_frame(
            &mut s,
            &TransferMessage::Offer(offer),
            MAX_CONTROL_FRAME_BYTES,
        )
        .await
        .unwrap();
        assert!(matches!(
            read_cbor_frame::<TransferMessage>(&mut r, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap(),
            TransferMessage::Accept(_)
        ));
        write_cbor_frame(
            &mut s,
            &TransferMessage::Ready(TransferReady {
                transfer_id: shared_tid,
                offer_commitment,
                bao_root: blake3_bytes(&data),
                total_bytes: data.len() as u64,
            }),
            MAX_CONTROL_FRAME_BYTES,
        )
        .await
        .unwrap();
        assert!(matches!(
            read_cbor_frame::<TransferMessage>(&mut r, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap(),
            TransferMessage::Start(_)
        ));
        let mut ds = conn.open_uni().await.unwrap();
        write_stream_kind(&mut ds, STREAM_KIND_TRANSFER_DATA)
            .await
            .unwrap();
        write_cbor_frame(
            &mut ds,
            &TransferDataHeader {
                version: PROTOCOL_VERSION_V1,
                transfer_id: shared_tid,
            },
            256,
        )
        .await
        .unwrap();
        ds.write_all(&data).await.unwrap();
        ds.finish().unwrap();
        assert!(matches!(
            read_cbor_frame::<TransferMessage>(&mut r, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap(),
            TransferMessage::Complete(_)
        ));
        ep.close().await;
    };

    let (p1, p2) = (vec![0x11u8; 12 * 1024], vec![0x22u8; 12 * 1024]);
    let (t1, t2) = (
        tokio::spawn(send_one(id_a1, ticket_b.clone(), p1.clone())),
        tokio::spawn(send_one(id_a2, ticket_b, p2.clone())),
    );
    let (mut accepted, mut completed, mut cmd_id) = (0, 0, 1u64);
    tokio::time::timeout(Duration::from_secs(10), async {
        while completed < 2 {
            match ev_b.recv().await {
                Ok(CoreEvent::TransferOfferReceived { local_id, .. }) => {
                    assert!(
                        core_b
                            .send(
                                cmd_id,
                                CoreCommand::RespondToTransferOffer {
                                    local_id,
                                    accept: true
                                }
                            )
                            .await
                            .accepted
                    );
                    (cmd_id, accepted) = (cmd_id + 1, accepted + 1);
                }
                Ok(CoreEvent::TransferTerminal { state, .. }) => {
                    assert!(
                        matches!(state, TransferState::Completed { .. }),
                        "got {state:?}"
                    );
                    completed += 1;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("timed out completing duplicate-TransferId concurrent transfers");
    assert_eq!(accepted, 2);
    let ((), ()) = (t1.await.unwrap(), t2.await.unwrap());
    let (f1, f2) = (
        std::fs::read(recv_dir.path().join("dup.bin")).unwrap(),
        std::fs::read(recv_dir.path().join("dup (1).bin")).unwrap(),
    );
    assert!((f1 == p1 && f2 == p2) || (f1 == p2 && f2 == p1));
    assert_eq!(
        std::fs::read_dir(recv_dir.path().join(STAGING_DIR_NAME))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
            .count(),
        0
    );
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_sender_streaming_idle_timeout_aborts_stalled_receiver_and_releases_permits() {
    let src_dir = tempfile::tempdir().unwrap();
    let big_file = src_dir.path().join("stalled_12m.bin");
    std::fs::write(&big_file, vec![0x5Au8; 12 * 1024 * 1024]).unwrap();
    let (id_a, id_b) = (
        LocalIdentity::generate("sender").unwrap(),
        LocalIdentity::generate("stalled-recv").unwrap(),
    );
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);
    let mock_ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let ticket_b = mock_ep
        .connection_ticket()
        .unwrap()
        .encode_string()
        .unwrap();
    let mock_task = tokio::spawn(async move {
        let conn = mock_ep.accept().await.unwrap().unwrap();
        run_identity_handshake_with_caps(
            &conn,
            mock_ep.local_principal(),
            &id_b,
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
        let TransferMessage::Offer(offer) = read_cbor_frame(&mut r, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap()
        else {
            panic!()
        };
        write_cbor_frame(
            &mut s,
            &TransferMessage::Accept(TransferAccept {
                transfer_id: offer.transfer_id,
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
                transfer_id: offer.transfer_id,
            }),
            MAX_CONTROL_FRAME_BYTES,
        )
        .await
        .unwrap();
        let _stalled_uni = conn.accept_uni().await.unwrap();
        let msg: TransferMessage = read_cbor_frame(&mut r, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap();
        assert!(
            matches!(
                msg,
                TransferMessage::Cancel(TransferCancel {
                    reason: TransferCancelReason::TimedOut,
                    ..
                })
            ),
            "got {msg:?}"
        );
        mock_ep.close().await;
    });
    let core_a = start_core_with_config(
        id_a,
        trust_a,
        CoreConfig {
            transport: loopback_cfg(),
            transfer_idle_timeout: Duration::from_millis(450),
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
                    ticket: ticket_b,
                    source_path: big_file
                }
            )
            .await
            .accepted
    );
    let term = wait_terminal(&mut ev_a).await;
    assert!(
        matches!(&term, TransferState::Failed { reason } if reason.contains("idle timeout")),
        "got {term:?}"
    );
    mock_task.await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    core_a.shutdown().await;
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
    .expect("offer timeout")
}
async fn wait_state(
    rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>,
    pred: impl Fn(&TransferState) -> bool,
) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(CoreEvent::TransferStateChanged { state, .. }) = rx.recv().await
                && pred(&state)
            {
                return;
            }
        }
    })
    .await
    .expect("state timeout")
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
