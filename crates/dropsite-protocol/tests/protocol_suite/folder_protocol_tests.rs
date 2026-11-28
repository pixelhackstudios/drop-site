use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, CompletionDurability, EXT_CAP_FOLDER_TRANSFER_V1, ExtCapabilitiesV2,
    FolderAuditProgress, FolderFinalizeProgress, FolderManifestChunk, FolderMessage, FolderOffer,
    FolderPrepareProgress, FolderStageProgress, FolderStart, FolderTreeRootHasher, FolderWirePhase,
    MAX_CONTROL_FRAME_BYTES, MAX_EXT_CAPABILITIES, MAX_MANIFEST_CHUNK_BYTES, PROTOCOL_VERSION_V1,
    PROTOCOL_VERSION_V2, ReceiverFolderFsm, SenderFolderFsm, TransferId, audit_phase_deadline_secs,
    decode_canonical_bounded, encode_cde_bounded, finalize_phase_deadline_secs,
    folder_offer_commitment, manifest_phase_deadline_secs, negotiate_protocol_version,
    staging_phase_deadline_secs, v2_session_transcript_hash, verify_folder_offer_commitment,
};

fn sample_folder_offer(
    file_count: u64,
    dir_count: u64,
    total_bytes: u64,
    manifest_bytes: u64,
) -> FolderOffer {
    FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id: TransferId([0x7A; 16]),
        root_name: "Project.v1".into(),
        file_count,
        dir_count,
        total_bytes,
        manifest_bytes,
        manifest_hash: [0x5B; 32],
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    }
}

#[test]
fn test_v2_version_negotiation_and_ext_capabilities_transcript_binding() {
    assert_eq!(
        negotiate_protocol_version(&[1, 2], &[1]).unwrap(),
        PROTOCOL_VERSION_V1
    );
    assert_eq!(
        negotiate_protocol_version(&[1, 2], &[1, 2]).unwrap(),
        PROTOCOL_VERSION_V2
    );
    assert!(negotiate_protocol_version(&[2], &[1]).is_err());
    assert!(negotiate_protocol_version(&[1, 2], &[]).is_err());
    assert!(negotiate_protocol_version(&[1, 2], &[1; 17]).is_err());

    // Valid sorted unique ext capabilities including unknown future token.
    let caps_a = ExtCapabilitiesV2 {
        caps: vec![
            EXT_CAP_FOLDER_TRANSFER_V1.into(),
            "dropsite.resume.v1".into(),
        ],
    };
    let caps_b = ExtCapabilitiesV2 {
        caps: vec![EXT_CAP_FOLDER_TRANSFER_V1.into()],
    };
    assert!(caps_a.validate_bounds().is_ok());
    assert!(caps_a.contains(EXT_CAP_FOLDER_TRANSFER_V1));

    let h_base = [0x11; 32];
    let hs1 = v2_session_transcript_hash(&h_base, &caps_a, &caps_b).unwrap();
    let hs2 = v2_session_transcript_hash(&h_base, &caps_b, &caps_a).unwrap();
    assert_ne!(hs1, hs2, "session transcript must be role-ordered");

    // Unsorted, duplicate, invalid chars, or >64 entries rejected.
    assert!(
        ExtCapabilitiesV2 {
            caps: vec!["b".into(), "a".into()]
        }
        .validate_bounds()
        .is_err()
    );
    assert!(
        ExtCapabilitiesV2 {
            caps: vec!["a".into(), "a".into()]
        }
        .validate_bounds()
        .is_err()
    );
    assert!(
        ExtCapabilitiesV2 {
            caps: vec!["UPPER".into()]
        }
        .validate_bounds()
        .is_err()
    );
    assert!(
        ExtCapabilitiesV2 {
            caps: vec!["".into()]
        }
        .validate_bounds()
        .is_err()
    );
    let too_many = (0..=MAX_EXT_CAPABILITIES)
        .map(|i| format!("cap.{i:03}"))
        .collect();
    assert!(
        ExtCapabilitiesV2 { caps: too_many }
            .validate_bounds()
            .is_err()
    );
}

#[test]
fn test_folder_offer_commitment_tree_root_and_deadlines() {
    let h_session = [0x33; 32];
    let offer = sample_folder_offer(2, 1, 50_000, 256);
    let c = folder_offer_commitment(&h_session, &offer).unwrap();
    assert!(verify_folder_offer_commitment(&h_session, &offer, &c).is_ok());

    let mut tampered = offer.clone();
    tampered.manifest_hash[0] ^= 0xFF;
    assert!(verify_folder_offer_commitment(&h_session, &tampered, &c).is_err());
    assert!(verify_folder_offer_commitment(&[0x44; 32], &offer, &c).is_err());

    let mut h1 = FolderTreeRootHasher::new(&offer.manifest_hash);
    h1.push_file_root(&[0x01; 32]);
    h1.push_file_root(&[0x02; 32]);
    let r1 = h1.finalize();

    let mut h2 = FolderTreeRootHasher::new(&offer.manifest_hash);
    h2.push_file_root(&[0x02; 32]);
    h2.push_file_root(&[0x01; 32]);
    assert_ne!(
        r1,
        h2.finalize(),
        "tree_root must depend on canonical file order"
    );

    // Deadlines stay within configured floor and ceiling.
    assert_eq!(manifest_phase_deadline_secs(100), 60);
    assert_eq!(manifest_phase_deadline_secs(100 * 1024 * 1024), 300);
    assert_eq!(staging_phase_deadline_secs(10), 60);
    assert_eq!(staging_phase_deadline_secs(100_000), 600);
    assert_eq!(audit_phase_deadline_secs(10), 60);
    assert_eq!(audit_phase_deadline_secs(200_000), 600);
    assert_eq!(finalize_phase_deadline_secs(0), 60);
    assert_eq!(finalize_phase_deadline_secs(100_000), 600);
}

#[test]
fn test_folder_fsm_happy_path_including_distinct_audit_and_finalize_progress() {
    let h_session = [0xAB; 32];
    let offer = sample_folder_offer(2, 3, 128 * 1024, 100);
    let mut tx = SenderFolderFsm::new(h_session, offer.clone()).unwrap();
    let mut rx = ReceiverFolderFsm::new(h_session);

    let commit = rx.on_offer(offer.clone()).unwrap();
    assert_eq!(commit, tx.offer_commitment());

    let accept = rx.on_local_accept().unwrap();
    tx.on_accept(&accept).unwrap();

    // Two sequential chunks totaling exact 100 bytes.
    let c0 = FolderManifestChunk {
        transfer_id: offer.transfer_id,
        seq: 0,
        data: vec![1; 60],
        is_last: false,
    };
    let c1 = FolderManifestChunk {
        transfer_id: offer.transfer_id,
        seq: 1,
        data: vec![2; 40],
        is_last: true,
    };
    assert!(!rx.on_manifest_chunk(&c0).unwrap());
    assert!(rx.on_manifest_chunk(&c1).unwrap());
    tx.on_manifest_sent().unwrap();

    // Receiver stage progress heartbeats during mkdir.
    let sp1 = rx.on_local_stage_progress(1).unwrap();
    tx.on_stage_progress(&sp1).unwrap();
    let sp2 = rx.on_local_stage_progress(3).unwrap();
    tx.on_stage_progress(&sp2).unwrap();

    let start = rx.on_local_start().unwrap();
    tx.on_start(&start).unwrap();

    // Lazy per-file prep progress across entry 0 (64 KiB) and entry 1 (64 KiB).
    rx.on_prepare_progress(
        &FolderPrepareProgress {
            transfer_id: offer.transfer_id,
            entry_index: 0,
            file_hashed_bytes: 32 * 1024,
        },
        64 * 1024,
    )
    .unwrap();
    rx.on_prepare_progress(
        &FolderPrepareProgress {
            transfer_id: offer.transfer_id,
            entry_index: 0,
            file_hashed_bytes: 64 * 1024,
        },
        64 * 1024,
    )
    .unwrap();
    rx.on_prepare_progress(
        &FolderPrepareProgress {
            transfer_id: offer.transfer_id,
            entry_index: 1,
            file_hashed_bytes: 64 * 1024,
        },
        64 * 1024,
    )
    .unwrap();

    // Distinct post-stream audit progress (separate work unit from completed prep bytes!).
    rx.on_audit_progress(&FolderAuditProgress {
        transfer_id: offer.transfer_id,
        entries_audited: 2,
    })
    .unwrap();
    rx.on_audit_progress(&FolderAuditProgress {
        transfer_id: offer.transfer_id,
        entries_audited: 5,
    })
    .unwrap();

    let mut th = FolderTreeRootHasher::new(&offer.manifest_hash);
    th.push_file_root(&[0xAA; 32]);
    th.push_file_root(&[0xBB; 32]);
    let tree_root = th.finalize();

    tx.on_stream_finished(tree_root).unwrap();
    rx.on_tree_verified(tree_root).unwrap();

    // Receiver bottom-up dir sync heartbeats (max = dir_count + 1 = 4).
    let fp1 = rx.on_local_finalize_progress(2).unwrap();
    tx.on_finalize_progress(&fp1).unwrap();
    let fp2 = rx.on_local_finalize_progress(4).unwrap();
    tx.on_finalize_progress(&fp2).unwrap();

    let complete = rx
        .on_durably_finalized(CompletionDurability::FullDirectoryAndFileSync)
        .unwrap();
    let enc = encode_cde_bounded(
        &FolderMessage::Complete(complete.clone()),
        MAX_CONTROL_FRAME_BYTES,
    )
    .unwrap();
    let dec: FolderMessage = decode_canonical_bounded(&enc, MAX_CONTROL_FRAME_BYTES).unwrap();
    assert_eq!(dec, FolderMessage::Complete(complete.clone()));

    let dur = tx.on_complete(&complete).unwrap();
    assert_eq!(dur, CompletionDurability::FullDirectoryAndFileSync);
    assert_eq!(tx.phase(), FolderWirePhase::Completed);
    assert_eq!(rx.phase(), FolderWirePhase::Completed);
}

#[test]
fn test_folder_fsm_rejects_empty_chunks_bad_heartbeats_and_tampered_commitments() {
    let h_session = [0xCC; 32];
    let offer = sample_folder_offer(1, 1, 64 * 1024, 50);
    let mut rx = ReceiverFolderFsm::new(h_session);
    rx.on_offer(offer.clone()).unwrap();
    rx.on_local_accept().unwrap();

    // Empty chunk rejected both at bounds and FSM.
    let empty = FolderManifestChunk {
        transfer_id: offer.transfer_id,
        seq: 0,
        data: vec![],
        is_last: false,
    };
    assert!(
        FolderMessage::ManifestChunk(empty.clone())
            .validate_bounds()
            .is_err()
    );
    assert!(rx.on_manifest_chunk(&empty).is_err());

    // Wrong seq, early is_last, missing is_last at exact end rejected.
    assert!(
        rx.on_manifest_chunk(&FolderManifestChunk {
            transfer_id: offer.transfer_id,
            seq: 1,
            data: vec![1; 50],
            is_last: true
        })
        .is_err()
    );
    assert!(
        rx.on_manifest_chunk(&FolderManifestChunk {
            transfer_id: offer.transfer_id,
            seq: 0,
            data: vec![1; 10],
            is_last: true
        })
        .is_err()
    );
    assert!(
        rx.on_manifest_chunk(&FolderManifestChunk {
            transfer_id: offer.transfer_id,
            seq: 0,
            data: vec![1; 50],
            is_last: false
        })
        .is_err()
    );

    assert!(
        rx.on_manifest_chunk(&FolderManifestChunk {
            transfer_id: offer.transfer_id,
            seq: 0,
            data: vec![1; 50],
            is_last: true
        })
        .unwrap()
    );
    // Extra chunk after is_last rejected.
    assert!(
        rx.on_manifest_chunk(&FolderManifestChunk {
            transfer_id: offer.transfer_id,
            seq: 1,
            data: vec![1],
            is_last: true
        })
        .is_err()
    );

    let start = rx.on_local_start().unwrap();
    // Repeated / sub-16KiB prep progress rejected; prep after audit rejected; audit > total_entries rejected.
    assert!(
        rx.on_prepare_progress(
            &FolderPrepareProgress {
                transfer_id: offer.transfer_id,
                entry_index: 0,
                file_hashed_bytes: 100
            },
            64 * 1024
        )
        .is_err()
    );
    rx.on_prepare_progress(
        &FolderPrepareProgress {
            transfer_id: offer.transfer_id,
            entry_index: 0,
            file_hashed_bytes: 32 * 1024,
        },
        64 * 1024,
    )
    .unwrap();
    assert!(
        rx.on_prepare_progress(
            &FolderPrepareProgress {
                transfer_id: offer.transfer_id,
                entry_index: 0,
                file_hashed_bytes: 32 * 1024
            },
            64 * 1024
        )
        .is_err()
    );
    rx.on_audit_progress(&FolderAuditProgress {
        transfer_id: offer.transfer_id,
        entries_audited: 1,
    })
    .unwrap();
    assert!(
        rx.on_audit_progress(&FolderAuditProgress {
            transfer_id: offer.transfer_id,
            entries_audited: 1
        })
        .is_err()
    );
    assert!(
        rx.on_audit_progress(&FolderAuditProgress {
            transfer_id: offer.transfer_id,
            entries_audited: 3
        })
        .is_err()
    );
    assert!(
        rx.on_prepare_progress(
            &FolderPrepareProgress {
                transfer_id: offer.transfer_id,
                entry_index: 0,
                file_hashed_bytes: 64 * 1024
            },
            64 * 1024
        )
        .is_err()
    );

    // Sender rejects tampered FolderStart offer_commitment and invalid Stage/Finalize progress.
    let mut tx = SenderFolderFsm::new(h_session, offer.clone()).unwrap();
    tx.on_accept(&dropsite_protocol::FolderAccept {
        transfer_id: offer.transfer_id,
    })
    .unwrap();
    tx.on_manifest_sent().unwrap();
    assert!(
        tx.on_stage_progress(&FolderStageProgress {
            transfer_id: offer.transfer_id,
            dirs_created: 0
        })
        .is_err()
    );
    assert!(
        tx.on_stage_progress(&FolderStageProgress {
            transfer_id: offer.transfer_id,
            dirs_created: 2
        })
        .is_err()
    );
    let mut bad_start = FolderStart {
        transfer_id: start.transfer_id,
        offer_commitment: start.offer_commitment,
    };
    bad_start.offer_commitment[0] ^= 0xFF;
    assert!(tx.on_start(&bad_start).is_err());
    tx.on_start(&start).unwrap();
    tx.on_stream_finished([0x12; 32]).unwrap();
    assert!(
        tx.on_finalize_progress(&FolderFinalizeProgress {
            transfer_id: offer.transfer_id,
            dirs_synced: 0
        })
        .is_err()
    );
    assert!(
        tx.on_finalize_progress(&FolderFinalizeProgress {
            transfer_id: offer.transfer_id,
            dirs_synced: 3
        })
        .is_err()
    );
}

#[test]
fn test_p1_07_max_16mib_manifest_stream_and_oversized_chunk_fsm_rejection() {
    let h_session = [0xDD; 32];
    let max_manifest = 16u64 * 1024 * 1024;
    assert_eq!(manifest_phase_deadline_secs(max_manifest), 256);
    let offer = sample_folder_offer(100_000, 0, 1024 * 1024 * 1024, max_manifest);
    let mut rx = ReceiverFolderFsm::new(h_session);
    rx.on_offer(offer.clone()).unwrap();
    rx.on_local_accept().unwrap();

    // P2: Oversized chunk (> MAX_MANIFEST_CHUNK_BYTES) rejected directly inside FSM.
    let oversized = FolderManifestChunk {
        transfer_id: offer.transfer_id,
        seq: 0,
        data: vec![0xAA; MAX_MANIFEST_CHUNK_BYTES + 1],
        is_last: false,
    };
    assert!(rx.on_manifest_chunk(&oversized).is_err());

    // P1-07: Full 16 MiB manifest = 342 chunks (341 * 48 KiB + 1 * 16 KiB) accepted cleanly
    // without artificial 1/s heartbeat throttling.
    let mut remaining = max_manifest as usize;
    let mut seq = 0u64;
    while remaining > 0 {
        let len = remaining.min(MAX_MANIFEST_CHUNK_BYTES);
        remaining -= len;
        let done = rx
            .on_manifest_chunk(&FolderManifestChunk {
                transfer_id: offer.transfer_id,
                seq,
                data: vec![0x55; len],
                is_last: remaining == 0,
            })
            .unwrap();
        assert_eq!(done, remaining == 0);
        seq += 1;
    }
    assert_eq!(seq, 342);
    assert_eq!(rx.phase(), FolderWirePhase::StagingDirs);
}
