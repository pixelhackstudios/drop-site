use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use dropsite_core::wire::{
    read_cbor_frame, read_stream_kind, run_identity_handshake_with_caps, write_cbor_frame,
};
use dropsite_core::{
    BudgetSnapshot, CompletionDurability, CoreCommand, CoreConfig, CoreEvent, FinalizeFaultHooks,
    RecoveryOutcome, StreamIoFaultHooks, TransferBudgetConfig, TransferState,
    start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    HandshakeRole, MAX_CONTROL_FRAME_BYTES, STREAM_KIND_TRANSFER_CONTROL, TransferAccept,
    TransferComplete, TransferMessage, TransferStart, transfer_offer_commitment,
};
use dropsite_transfers::{
    ConfinedReceiveRoot, FinalizationPhase, FinalizationRecord, STAGING_COORD_LOCK_NAME,
    STAGING_DIR_NAME, file_evidence_from_handle, stream_blake3_file,
};
use dropsite_transport::{InterfacePolicy, IrohEndpoint, LanTransportConfig};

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

#[tokio::test]
async fn test_p1_14_core_post_rename_verify_failure_preserves_file_and_recovers_on_restart() {
    let (src_dir, recv_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let payload = b"p1-14-committed-payload-must-survive";
    let src_file = src_dir.path().join("p14.bin");
    std::fs::write(&src_file, payload).unwrap();

    let (id_a, id_b) = (
        LocalIdentity::generate("alice").unwrap(),
        LocalIdentity::generate("bob").unwrap(),
    );
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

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
        finalize_fault_hooks: FinalizeFaultHooks {
            simulate_post_rename_verify_failure: true,
            ..Default::default()
        },
        ..cfg_a.clone()
    };
    let core_a = start_core_with_config(id_a, trust_a, cfg_a).await.unwrap();
    let core_b = start_core_with_config(id_b, trust_b, cfg_b).await.unwrap();
    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
    let ticket_b = core_b.snapshot().connection_ticket;

    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFile {
                    ticket: ticket_b,
                    source_path: src_file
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

    let term_b = wait_terminal(&mut ev_b).await;
    let term_a = wait_terminal(&mut ev_a).await;
    // Receiver MUST classify post-rename verification failure as FinalizedDurabilityUncertain and NOT send Complete!
    assert!(
        matches!(&term_b, TransferState::FinalizedDurabilityUncertain { final_name, .. } if final_name == "p14.bin"),
        "got {term_b:?}"
    );
    assert!(
        matches!(&term_a, TransferState::CompletionUncertain { .. }),
        "sender got {term_a:?}"
    );
    assert_eq!(
        std::fs::read(recv_dir.path().join("p14.bin")).unwrap(),
        payload
    );
    assert_eq!(
        std::fs::read_dir(recv_dir.path().join(STAGING_DIR_NAME))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
            .count(),
        1
    );
    core_a.shutdown().await;
    core_b.shutdown().await;

    // Restart Core: startup recovery verifies preserved journal and surfaces outcome in CoreSnapshot!
    let core_r = start_core_with_config(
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
    let snap = core_r.snapshot();
    assert!(
        snap.startup_recovery_errors.is_empty(),
        "errors: {:?}",
        snap.startup_recovery_errors
    );
    assert!(snap.startup_recovery_outcomes.iter().any(|item| matches!(
        &item.outcome,
        RecoveryOutcome::RecoveredCompleted { final_name }
            | RecoveryOutcome::RecoveredIdentityUncertain { final_name, .. } if final_name == "p14.bin"
    )), "outcomes: {:?}", snap.startup_recovery_outcomes);
    assert_eq!(
        std::fs::read_dir(recv_dir.path().join(STAGING_DIR_NAME))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
            .count(),
        0
    );
    core_r.shutdown().await;
}

#[tokio::test]
async fn test_p1_16_wire_durability_propagates_to_sender_and_uncertain_recovery_surfaces() {
    // Part A: Mock Windows-style receiver reports `FileFlushedDirectorySyncUnavailable` in TransferComplete.
    // Sender MUST reflect that exact durability in TransferState::Completed and TransferView::durability!
    let src_dir = tempfile::tempdir().unwrap();
    let data = b"wire-durability-contract-check";
    let src_file = src_dir.path().join("dur.bin");
    std::fs::write(&src_file, data).unwrap();
    let (id_a, id_b) = (
        LocalIdentity::generate("sender").unwrap(),
        LocalIdentity::generate("win-recv").unwrap(),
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
        let v = run_identity_handshake_with_caps(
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
        let commitment = transfer_offer_commitment(&v.h_id, &offer).unwrap();
        write_cbor_frame(
            &mut s,
            &TransferMessage::Accept(TransferAccept {
                transfer_id: offer.transfer_id,
            }),
            MAX_CONTROL_FRAME_BYTES,
        )
        .await
        .unwrap();
        let TransferMessage::Ready(ready) = read_cbor_frame(&mut r, MAX_CONTROL_FRAME_BYTES)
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
        let mut uni = conn.accept_uni().await.unwrap();
        let mut drain = [0u8; 4096];
        while let Some(n) = uni.read(&mut drain).await.unwrap() {
            if n == 0 {
                break;
            }
        }
        write_cbor_frame(
            &mut s,
            &TransferMessage::Complete(TransferComplete {
                transfer_id: offer.transfer_id,
                offer_commitment: commitment,
                final_bytes: offer.total_bytes,
                bao_root: ready.bao_root,
                durability: CompletionDurability::FileFlushedDirectorySyncUnavailable,
            }),
            MAX_CONTROL_FRAME_BYTES,
        )
        .await
        .unwrap();
        let _ = s.finish();
        let _ = tokio::time::timeout(Duration::from_millis(250), s.wait_acknowledged()).await;
        mock_ep.close().await;
    });

    let core_a = start_core_with_config(
        id_a,
        trust_a,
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
    let mut ev_a = core_a.subscribe();
    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFile {
                    ticket: ticket_b,
                    source_path: src_file
                }
            )
            .await
            .accepted
    );
    let term_a = wait_terminal(&mut ev_a).await;
    assert_eq!(
        term_a,
        TransferState::Completed {
            final_name: "dur.bin".into(),
            durability: CompletionDurability::FileFlushedDirectorySyncUnavailable,
        }
    );
    let rec_a = core_a.snapshot().terminal_transfers.pop_back().unwrap();
    assert_eq!(
        rec_a.view.durability,
        Some(CompletionDurability::FileFlushedDirectorySyncUnavailable)
    );
    mock_task.await.unwrap();
    core_a.shutdown().await;

    // Part B: Startup recovery record without birth time (`btime_nanos: None`) MUST surface
    // `RecoveryOutcome::RecoveredIdentityUncertain` in `CoreSnapshot::startup_recovery_outcomes`!
    let recv_dir = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(recv_dir.path()).unwrap();
    let final_path = recv_dir.path().join("no_btime.bin");
    std::fs::write(&final_path, b"no-birth-time-file").unwrap();
    let mut f = std::fs::File::open(&final_path).unwrap();
    let mut ev = file_evidence_from_handle(&f).unwrap();
    ev.btime_nanos = None;
    let (len, hash) = stream_blake3_file(&mut f).unwrap();
    drop(f);
    let key = "abcd1234abcd1234abcd1234abcd1234";
    let tdir = recv_dir.path().join(STAGING_DIR_NAME).join(key);
    std::fs::create_dir_all(&tdir).unwrap();
    let record = FinalizationRecord {
        staging_key: key.into(),
        desired_name: "no_btime.bin".into(),
        attempted_name: "no_btime.bin".into(),
        staged_evidence: ev,
        total_bytes: len,
        expected_bao_root: hash,
        phase: FinalizationPhase::Finalizing,
    };
    let encoded = dropsite_protocol::encode_cde_bounded(&record, 8192).unwrap();
    std::fs::File::create(tdir.join("finalize.cbor"))
        .unwrap()
        .write_all(&encoded)
        .unwrap();
    drop(root);

    let core_u = start_core_with_config(
        LocalIdentity::generate("uncertain-check").unwrap(),
        Arc::new(FileTrustStore::ephemeral()),
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let snap = core_u.snapshot();
    assert!(
        snap.startup_recovery_errors.is_empty(),
        "errors: {:?}",
        snap.startup_recovery_errors
    );
    assert!(snap.startup_recovery_outcomes.iter().any(|item| item.staging_key == key
        && matches!(&item.outcome, RecoveryOutcome::RecoveredIdentityUncertain { final_name, .. } if final_name == "no_btime.bin")
    ), "expected RecoveredIdentityUncertain in snapshot: {:?}", snap.startup_recovery_outcomes);
    core_u.shutdown().await;
}

#[tokio::test]
async fn test_p1_15_core_cancel_during_suspended_receiver_write_joins_worker_and_cleans_staging() {
    let (src_dir, recv_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let payload: Vec<u8> = (0..512 * 1024)
        .map(|i| ((i * 13 + 1) & 0xFF) as u8)
        .collect();
    let src_file = src_dir.path().join("slow_write.bin");
    std::fs::write(&src_file, &payload).unwrap();

    let (id_a, id_b) = (
        LocalIdentity::generate("alice").unwrap(),
        LocalIdentity::generate("bob").unwrap(),
    );
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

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
        stream_io_fault_hooks: StreamIoFaultHooks {
            write_delay_ms: 300,
            ..Default::default()
        },
        ..cfg_a.clone()
    };
    let core_a = start_core_with_config(id_a, trust_a, cfg_a).await.unwrap();
    let core_b = start_core_with_config(id_b, trust_b, cfg_b).await.unwrap();
    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
    let ticket_b = core_b.snapshot().connection_ticket;

    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFile {
                    ticket: ticket_b,
                    source_path: src_file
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
    wait_state(&mut ev_b, |s| matches!(s, TransferState::Streaming)).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        core_b
            .send(3, CoreCommand::CancelTransfer { local_id: lid_b })
            .await
            .accepted
    );

    let term_b = wait_terminal(&mut ev_b).await;
    let _ = wait_terminal(&mut ev_a).await;
    assert!(
        matches!(term_b, TransferState::Cancelled { .. }),
        "got {term_b:?}"
    );
    assert!(!recv_dir.path().join("slow_write.bin").exists());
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
