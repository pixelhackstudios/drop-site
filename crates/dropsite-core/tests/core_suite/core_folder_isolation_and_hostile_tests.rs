use std::fs;
use std::sync::Arc;
use std::time::Duration;

use dropsite_core::wire::{
    HandshakePolicy, read_cbor_frame, read_stream_kind, run_identity_handshake_with_policy,
    write_cbor_frame, write_stream_kind,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, TransferBudgetConfig, TransferState,
    start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, ErrorCode, FolderAccept, FolderDataHeader, FolderManifestChunk,
    FolderMessage, FolderOffer, FolderPrepareProgress, FolderStart, HandshakeRole,
    MAX_CONTROL_FRAME_BYTES, MAX_FOLDER_DATA_HEADER_BYTES, MAX_MANIFEST_CHUNK_BYTES,
    MAX_TRANSFER_DATA_HEADER_BYTES, PROTOCOL_VERSION_V1, PROTOCOL_VERSION_V2,
    STREAM_KIND_FOLDER_CONTROL, STREAM_KIND_FOLDER_DATA, STREAM_KIND_TRANSFER_CONTROL,
    STREAM_KIND_TRANSFER_DATA, TransferDataHeader, TransferId, TransferMessage, TransferOffer,
    TransferRejectReason, folder_offer_commitment,
};
use dropsite_transfers::{
    CanonicalManifestEncoder, ManifestFileEntry, ResourceBudgetManager, STAGING_COORD_LOCK_NAME,
    STAGING_DIR_NAME, ValidatedFileName, ValidatedRelPath, compute_manifest_digest,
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
async fn test_folder_session_and_kind_isolation_duplicate_id_and_cross_kind_data_rejection() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("iso-a").unwrap();
    let id_b = LocalIdentity::generate("iso-b").unwrap();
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
    let ticket = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();
    let shared_tid = TransferId([0xCC; 16]);

    let ep1 = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn1 = ep1.connect_ticket(&ticket).await.unwrap();
    run_identity_handshake_with_policy(
        &conn1,
        ep1.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        HandshakePolicy::v2(true),
    )
    .await
    .unwrap();

    let ep2 = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn2 = ep2.connect_ticket(&ticket).await.unwrap();
    run_identity_handshake_with_policy(
        &conn2,
        ep2.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        HandshakePolicy::v2(true),
    )
    .await
    .unwrap();

    // Register a SingleFile transfer on conn1 with `shared_tid`.
    let (mut s_sf, _r_sf) = conn1.open_bi().await.unwrap();
    write_stream_kind(&mut s_sf, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s_sf,
        &TransferMessage::Offer(TransferOffer {
            version: PROTOCOL_VERSION_V1,
            transfer_id: shared_tid,
            file_name: "single.bin".into(),
            total_bytes: 128,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let lid_sf = wait_offer_id(&mut ev_b).await;

    // Duplicate `shared_tid` as a Folder offer on SAME conn1 -> rejected with DuplicateTransferId!
    let folder_offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: shared_tid,
        root_name: "dup_dir".into(),
        file_count: 1,
        dir_count: 0,
        total_bytes: 64,
        manifest_bytes: 64,
        manifest_hash: [0x11; 32],
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let (mut s_dup, mut r_dup) = conn1.open_bi().await.unwrap();
    write_stream_kind(&mut s_dup, STREAM_KIND_FOLDER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s_dup,
        &FolderMessage::Offer(folder_offer.clone()),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let dup_rep: FolderMessage = read_cbor_frame(&mut r_dup, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(
        matches!(dup_rep, FolderMessage::Reject(r) if r.reason == TransferRejectReason::DuplicateTransferId)
    );

    // Same `shared_tid` as a Folder offer on DISTINCT conn2 -> accepted with distinct local_id!
    let (mut s2, _r2) = conn2.open_bi().await.unwrap();
    write_stream_kind(&mut s2, STREAM_KIND_FOLDER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s2,
        &FolderMessage::Offer(folder_offer),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let lid_f2 = wait_offer_id(&mut ev_b).await;
    assert_ne!(lid_sf, lid_f2);

    // Unsolicited cross-kind `STREAM_KIND_FOLDER_DATA` (`0x07`) on conn1 & `0x05` on conn2 are stopped cleanly.
    let mut bad_uni1 = conn1.open_uni().await.unwrap();
    write_stream_kind(&mut bad_uni1, STREAM_KIND_FOLDER_DATA)
        .await
        .unwrap();
    let _ = write_cbor_frame(
        &mut bad_uni1,
        &FolderDataHeader {
            version: PROTOCOL_VERSION_V2,
            transfer_id: shared_tid,
        },
        MAX_FOLDER_DATA_HEADER_BYTES,
    )
    .await;
    let mut bad_uni2 = conn2.open_uni().await.unwrap();
    write_stream_kind(&mut bad_uni2, STREAM_KIND_TRANSFER_DATA)
        .await
        .unwrap();
    let _ = write_cbor_frame(
        &mut bad_uni2,
        &TransferDataHeader {
            version: PROTOCOL_VERSION_V1,
            transfer_id: shared_tid,
        },
        MAX_TRANSFER_DATA_HEADER_BYTES,
    )
    .await;

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        core_b
            .snapshot()
            .pending_transfer_offers
            .contains_key(&lid_sf)
    );
    assert!(
        core_b
            .snapshot()
            .pending_transfer_offers
            .contains_key(&lid_f2)
    );

    let _ = core_b
        .send(
            1,
            CoreCommand::RespondToTransferOffer {
                local_id: lid_sf,
                accept: false,
            },
        )
        .await;
    let _ = core_b
        .send(
            2,
            CoreCommand::RespondToTransferOffer {
                local_id: lid_f2,
                accept: false,
            },
        )
        .await;
    ep1.close().await;
    ep2.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_hostile_folder_tampered_bao_progress_flood_and_lost_complete() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("hostile-fa").unwrap();
    let id_b = LocalIdentity::generate("hostile-fb").unwrap();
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
    let ticket = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket).await.unwrap();
    run_identity_handshake_with_policy(
        &conn,
        ep.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        HandshakePolicy::v2(true),
    )
    .await
    .unwrap();

    // Build a valid 1-file manifest for hostile streaming & flood checks.
    let bmgr = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let root_name = ValidatedFileName::parse("hostile_dir").unwrap();
    let files = vec![ManifestFileEntry {
        path: ValidatedRelPath::parse("bad.bin", 64).unwrap(),
        size: 64 * 1024,
    }];
    let (m_bytes, m_hash) = compute_manifest_digest(&root_name, &[], &files, &bmgr).unwrap();
    let mut enc =
        CanonicalManifestEncoder::new(&root_name, &[], &files, bmgr, MAX_MANIFEST_CHUNK_BYTES)
            .unwrap();
    let manifest_chunk = enc.next_chunk().unwrap().unwrap();
    assert!(manifest_chunk.is_last());

    // 1. Tampered Bao payload on `0x07` -> IntegrityFailed, zero published folder, clean staging!
    let tid1 = TransferId([0x71; 16]);
    let offer1 = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: tid1,
        root_name: "hostile_dir".into(),
        file_count: 1,
        dir_count: 0,
        total_bytes: 64 * 1024,
        manifest_bytes: m_bytes,
        manifest_hash: m_hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let (mut s1, mut r1) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s1, STREAM_KIND_FOLDER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s1,
        &FolderMessage::Offer(offer1),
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
        read_cbor_frame::<FolderMessage>(&mut r1, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap(),
        FolderMessage::Accept(_)
    ));
    write_cbor_frame(
        &mut s1,
        &FolderMessage::ManifestChunk(FolderManifestChunk {
            transfer_id: tid1,
            seq: 0,
            data: manifest_chunk.data().to_vec(),
            is_last: true,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    assert!(matches!(
        read_cbor_frame::<FolderMessage>(&mut r1, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap(),
        FolderMessage::Start(_)
    ));

    let mut uni1 = conn.open_uni().await.unwrap();
    write_stream_kind(&mut uni1, STREAM_KIND_FOLDER_DATA)
        .await
        .unwrap();
    write_cbor_frame(
        &mut uni1,
        &FolderDataHeader {
            version: PROTOCOL_VERSION_V2,
            transfer_id: tid1,
        },
        MAX_FOLDER_DATA_HEADER_BYTES,
    )
    .await
    .unwrap();
    let _ = uni1.write_all(&[0xFF; 128]).await;
    let _ = uni1.finish();
    let term1 = wait_terminal(&mut ev_b).await;
    assert!(
        matches!(term1, TransferState::Failed { ref reason } if reason.contains("IntegrityFailed")),
        "got {term1:?}"
    );
    assert!(!recv_dir.path().join("hostile_dir").exists());
    assert_eq!(
        fs::read_dir(recv_dir.path().join(STAGING_DIR_NAME))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
            .count(),
        0
    );

    // 2. Hostile FolderPrepareProgress flood -> ProtocolViolation!
    let tid2 = TransferId([0x72; 16]);
    let offer2 = FolderOffer {
        transfer_id: tid2,
        root_name: "flood_dir".into(),
        ..FolderOffer {
            version: PROTOCOL_VERSION_V2,
            transfer_id: tid2,
            root_name: "flood_dir".into(),
            file_count: 1,
            dir_count: 0,
            total_bytes: 64 * 1024,
            manifest_bytes: m_bytes,
            manifest_hash: m_hash,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }
    };
    let bmgr2 = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let rn2 = ValidatedFileName::parse("flood_dir").unwrap();
    let (m_bytes2, m_hash2) = compute_manifest_digest(&rn2, &[], &files, &bmgr2).unwrap();
    let mut enc2 =
        CanonicalManifestEncoder::new(&rn2, &[], &files, bmgr2, MAX_MANIFEST_CHUNK_BYTES).unwrap();
    let mc2 = enc2.next_chunk().unwrap().unwrap();
    let offer2 = FolderOffer {
        manifest_bytes: m_bytes2,
        manifest_hash: m_hash2,
        ..offer2
    };

    let (mut s2, mut r2) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s2, STREAM_KIND_FOLDER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s2,
        &FolderMessage::Offer(offer2),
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
        read_cbor_frame::<FolderMessage>(&mut r2, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap(),
        FolderMessage::Accept(_)
    ));
    write_cbor_frame(
        &mut s2,
        &FolderMessage::ManifestChunk(FolderManifestChunk {
            transfer_id: tid2,
            seq: 0,
            data: mc2.data().to_vec(),
            is_last: true,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    assert!(matches!(
        read_cbor_frame::<FolderMessage>(&mut r2, MAX_CONTROL_FRAME_BYTES)
            .await
            .unwrap(),
        FolderMessage::Start(_)
    ));
    let mut uni2 = conn.open_uni().await.unwrap();
    write_stream_kind(&mut uni2, STREAM_KIND_FOLDER_DATA)
        .await
        .unwrap();
    write_cbor_frame(
        &mut uni2,
        &FolderDataHeader {
            version: PROTOCOL_VERSION_V2,
            transfer_id: tid2,
        },
        MAX_FOLDER_DATA_HEADER_BYTES,
    )
    .await
    .unwrap();
    for step in 1..=4u64 {
        let _ = write_cbor_frame(
            &mut s2,
            &FolderMessage::PrepareProgress(FolderPrepareProgress {
                transfer_id: tid2,
                entry_index: 0,
                file_hashed_bytes: step * 16 * 1024,
            }),
            MAX_CONTROL_FRAME_BYTES,
        )
        .await;
    }
    let err_rep: FolderMessage = read_cbor_frame(&mut r2, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(matches!(err_rep, FolderMessage::Error(e) if e.code == ErrorCode::ProtocolViolation));
    let term2 = wait_terminal(&mut ev_b).await;
    assert!(matches!(term2, TransferState::Failed { ref reason } if reason.contains("rate limit")));
    ep.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;

    // 3. Link drop after sender data FIN before FolderComplete -> sender reports CompletionUncertain!
    let src_dir = tempfile::tempdir().unwrap();
    let folder = src_dir.path().join("fin_drop_dir");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("a.bin"), vec![0x44u8; 32 * 1024]).unwrap();
    let id_s = LocalIdentity::generate("drop-fs").unwrap();
    let id_r = LocalIdentity::generate("drop-fr").unwrap();
    let (ts, tr) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_s, &ts, &id_r, &tr);
    let ep_r = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let ticket_r = ep_r.connection_ticket().unwrap().encode_string().unwrap();
    let r_task = tokio::spawn({
        let ep = ep_r.clone();
        async move {
            let conn = ep.accept().await.unwrap().unwrap();
            let v = run_identity_handshake_with_policy(
                &conn,
                ep.local_principal(),
                &id_r,
                HandshakeRole::Responder,
                HandshakePolicy::v2(true),
            )
            .await
            .unwrap();
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            assert_eq!(
                read_stream_kind(&mut r).await.unwrap(),
                STREAM_KIND_FOLDER_CONTROL
            );
            let FolderMessage::Offer(o) = read_cbor_frame(&mut r, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap()
            else {
                panic!()
            };
            let comm = folder_offer_commitment(&v.h_id, &o).unwrap();
            write_cbor_frame(
                &mut s,
                &FolderMessage::Accept(FolderAccept {
                    transfer_id: o.transfer_id,
                }),
                MAX_CONTROL_FRAME_BYTES,
            )
            .await
            .unwrap();
            let FolderMessage::ManifestChunk(_) = read_cbor_frame(&mut r, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap()
            else {
                panic!()
            };
            write_cbor_frame(
                &mut s,
                &FolderMessage::Start(FolderStart {
                    transfer_id: o.transfer_id,
                    offer_commitment: comm,
                }),
                MAX_CONTROL_FRAME_BYTES,
            )
            .await
            .unwrap();
            let mut uni = conn.accept_uni().await.unwrap();
            assert_eq!(
                read_stream_kind(&mut uni).await.unwrap(),
                STREAM_KIND_FOLDER_DATA
            );
            let mut buf = [0u8; 8192];
            while let Ok(Some(n)) = uni.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            conn.close(0, b"simulated-power-loss");
        }
    });
    let core_s = start_core_with_config(
        id_s,
        ts,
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
                CoreCommand::SendFolder {
                    ticket: ticket_r,
                    source_path: folder
                }
            )
            .await
            .accepted
    );
    let term_s = wait_terminal(&mut ev_s).await;
    assert!(
        matches!(term_s, TransferState::CompletionUncertain { .. }),
        "got {term_s:?}"
    );
    let _ = r_task.await;
    ep_r.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_s.budget_snapshot(), BudgetSnapshot::default());
    core_s.shutdown().await;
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
