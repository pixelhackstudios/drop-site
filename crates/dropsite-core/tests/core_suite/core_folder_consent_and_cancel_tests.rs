use std::fs;
use std::sync::Arc;
use std::time::Duration;

use dropsite_core::wire::{
    HandshakePolicy, read_cbor_frame, run_identity_handshake_with_policy, write_cbor_frame,
    write_stream_kind,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, FinalizeFaultHooks, TransferBudgetConfig,
    TransferKind, TransferState, start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderMessage, FolderOffer, HandshakeRole, MAX_CONTROL_FRAME_BYTES,
    PROTOCOL_VERSION_V2, STREAM_KIND_FOLDER_CONTROL, TransferId,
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
async fn test_folder_consent_decline_timeout_no_recv_dir_and_unsupported_cap() {
    let src_root = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let folder = src_root.path().join("offer_box");
    fs::create_dir_all(folder.join("sub")).unwrap();
    fs::write(folder.join("sub/a.txt"), b"hello").unwrap();

    let id_a = LocalIdentity::generate("alice").unwrap();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let id_c = LocalIdentity::generate("charlie-no-folder").unwrap();
    let id_d = LocalIdentity::generate("dave-no-recvdir").unwrap();
    let (ta, tb, tc, td) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &ta, &id_b, &tb);
    trust_pair(&id_a, &ta, &id_c, &tc);
    trust_pair(&id_a, &ta, &id_d, &td);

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
            transfer_consent_timeout: Duration::from_millis(600),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let core_c = start_core_with_config(
        id_c,
        tc,
        CoreConfig {
            transport: loopback_cfg(),
            advertise_folder_transfer: false,
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let core_d = start_core_with_config(
        id_d,
        td,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: None,
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();

    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
    let tb_ticket = core_b.snapshot().connection_ticket;

    // 1. User decline -> Rejected(UserDeclined), zero disk writes in receive_dir.
    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFolder {
                    ticket: tb_ticket.clone(),
                    source_path: folder.clone()
                }
            )
            .await
            .accepted
    );
    let lid1 = wait_offer_id(&mut ev_b).await;
    assert_eq!(fs::read_dir(recv_dir.path()).unwrap().count(), 0);
    assert!(
        core_b
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid1,
                    accept: false
                }
            )
            .await
            .accepted
    );
    assert!(
        matches!(wait_terminal(&mut ev_a).await, TransferState::Rejected { ref reason } if reason.contains("UserDeclined"))
    );
    assert!(
        matches!(wait_terminal(&mut ev_b).await, TransferState::Rejected { ref reason } if reason.contains("UserDeclined"))
    );
    assert_eq!(fs::read_dir(recv_dir.path()).unwrap().count(), 0);

    // 2. Consent timeout -> Rejected(TimedOut).
    assert!(
        core_a
            .send(
                3,
                CoreCommand::SendFolder {
                    ticket: tb_ticket,
                    source_path: folder.clone()
                }
            )
            .await
            .accepted
    );
    let _lid2 = wait_offer_id(&mut ev_b).await;
    assert!(
        matches!(wait_terminal(&mut ev_a).await, TransferState::Rejected { ref reason } if reason.contains("TimedOut"))
    );
    assert!(
        matches!(wait_terminal(&mut ev_b).await, TransferState::Rejected { ref reason } if reason.contains("TimedOut"))
    );

    // 3. Peer with `advertise_folder_transfer = false` -> Rejected(UnsupportedCapability).
    assert!(
        core_a
            .send(
                4,
                CoreCommand::SendFolder {
                    ticket: core_c.snapshot().connection_ticket,
                    source_path: folder.clone()
                }
            )
            .await
            .accepted
    );
    assert!(
        matches!(wait_terminal(&mut ev_a).await, TransferState::Rejected { ref reason } if reason.contains("UnsupportedCapability"))
    );

    // 4. Peer with `receive_dir: None` -> Rejected(InsufficientStorage).
    assert!(
        core_a
            .send(
                5,
                CoreCommand::SendFolder {
                    ticket: core_d.snapshot().connection_ticket,
                    source_path: folder
                }
            )
            .await
            .accepted
    );
    assert!(
        matches!(wait_terminal(&mut ev_a).await, TransferState::Rejected { ref reason } if reason.contains("InsufficientStorage"))
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_a.shutdown().await;
    core_b.shutdown().await;
    core_c.shutdown().await;
    core_d.shutdown().await;
}

#[tokio::test]
async fn test_folder_cancel_midstream_and_post_commit_preservation() {
    let src_root = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let big_folder = src_root.path().join("cancel_tree");
    fs::create_dir_all(&big_folder).unwrap();
    for i in 0..4u32 {
        fs::write(
            big_folder.join(format!("chunk_{i}.bin")),
            vec![(i as u8) + 1; 3 * 1024 * 1024],
        )
        .unwrap();
    }

    let id_a = LocalIdentity::generate("mid-a").unwrap();
    let id_b = LocalIdentity::generate("mid-b").unwrap();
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
                CoreCommand::SendFolder {
                    ticket: tb_ticket,
                    source_path: big_folder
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
        assert!(!recv_dir.path().join("cancel_tree").exists());
    }
    let stg = recv_dir.path().join(STAGING_DIR_NAME);
    if stg.exists() {
        assert_eq!(
            fs::read_dir(&stg)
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

    // Post-commit cancel: once atomic dir rename succeeded, cancel MUST preserve published folder!
    let recv_post = tempfile::tempdir().unwrap();
    let small_folder = src_root.path().join("post_commit_dir");
    fs::create_dir_all(&small_folder).unwrap();
    fs::write(small_folder.join("keep.txt"), b"must-not-be-deleted").unwrap();

    let id_pa = LocalIdentity::generate("post-a").unwrap();
    let id_pb = LocalIdentity::generate("post-b").unwrap();
    let (tpa, tpb) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_pa, &tpa, &id_pb, &tpb);

    let core_pa = start_core_with_config(
        id_pa,
        tpa,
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
    let core_pb = start_core_with_config(
        id_pb,
        tpb,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_post.path().to_path_buf()),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            finalize_fault_hooks: FinalizeFaultHooks {
                post_rename_delay_ms: 300,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut ev_pb = core_pb.subscribe();
    assert!(
        core_pa
            .send(
                1,
                CoreCommand::SendFolder {
                    ticket: core_pb.snapshot().connection_ticket,
                    source_path: small_folder
                }
            )
            .await
            .accepted
    );
    let lid_p = wait_offer_id(&mut ev_pb).await;
    assert!(
        core_pb
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid_p,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let published = recv_post.path().join("post_commit_dir");
    tokio::time::timeout(Duration::from_secs(10), async {
        while !published.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for atomic directory commit");
    let _ = core_pb
        .send(3, CoreCommand::CancelTransfer { local_id: lid_p })
        .await;
    let term_pb = wait_terminal(&mut ev_pb).await;
    assert!(
        matches!(term_pb, TransferState::Completed { ref final_name, .. } if final_name == "post_commit_dir"),
        "post-commit folder must complete, got {term_pb:?}"
    );
    assert_eq!(
        fs::read(recv_post.path().join("post_commit_dir/keep.txt")).unwrap(),
        b"must-not-be-deleted"
    );
    core_pa.shutdown().await;
    core_pb.shutdown().await;
}

#[tokio::test]
async fn test_folder_trust_revocation_terminates_pending_and_active_transfers() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("alice-rev").unwrap();
    let dev_a = id_a.device_id();
    let id_b = LocalIdentity::generate("bob-rev").unwrap();
    let (ta, tb) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &ta, &id_b, &tb);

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
    let mut ev_b = core_b.subscribe();
    let ticket_b = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket_b).await.unwrap();
    run_identity_handshake_with_policy(
        &conn,
        ep.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        HandshakePolicy::v2(true),
    )
    .await
    .unwrap();

    let mk_offer = |id_byte: u8, name: &str| FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([id_byte; 16]),
        root_name: name.into(),
        file_count: 1,
        dir_count: 0,
        total_bytes: 64,
        manifest_bytes: 64,
        manifest_hash: [id_byte; 32],
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let (mut s1, _r1) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s1, STREAM_KIND_FOLDER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s1,
        &FolderMessage::Offer(mk_offer(0x31, "pending_dir")),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let _lid1 = wait_offer_id(&mut ev_b).await;

    let (mut s2, mut r2) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s2, STREAM_KIND_FOLDER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s2,
        &FolderMessage::Offer(mk_offer(0x32, "active_dir")),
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
                    local_id: lid2,
                    accept: true
                }
            )
            .await
            .accepted
    );
    assert!(matches!(
        read_cbor_frame::<FolderMessage>(&mut r2, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap(),
        FolderMessage::Accept(_)
    ));

    assert!(
        core_b
            .send(2, CoreCommand::RevokeTrust { device_id: dev_a })
            .await
            .accepted
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    let snap = core_b.snapshot();
    assert!(snap.pending_transfer_offers.is_empty() && snap.active_transfers.is_empty());
    assert_eq!(snap.terminal_transfers.len(), 2);
    assert!(snap.terminal_transfers.iter().all(|r| r.view.kind == TransferKind::Folder
        && matches!(r.view.state, TransferState::Cancelled { ref reason } if reason.contains("TrustRevoked"))));

    ep.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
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

async fn wait_terminal(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> TransferState {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(CoreEvent::TransferTerminal { state, .. }) = rx.recv().await {
                return state;
            }
        }
    })
    .await
    .expect("terminal timeout")
}
