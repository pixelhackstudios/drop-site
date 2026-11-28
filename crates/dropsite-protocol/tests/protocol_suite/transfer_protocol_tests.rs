use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, CompletionDurability, ErrorCode, MAX_CONTROL_FRAME_BYTES,
    MAX_TRANSFER_DATA_HEADER_BYTES, MAX_TRANSFER_ERROR_DETAIL_BYTES, PROTOCOL_VERSION_V1,
    PROTOCOL_VERSION_V2, ReceiverTransferFsm, SenderTransferFsm, TransferAccept, TransferCancel,
    TransferCancelReason, TransferComplete, TransferDataHeader, TransferErrorFrame, TransferId,
    TransferMessage, TransferOffer, TransferPrepareProgress, TransferReady, TransferReject,
    TransferRejectReason, TransferStart, TransferWirePhase, decode_bounded, encode_cde_bounded,
    transfer_offer_commitment, verify_offer_commitment,
};

fn sample_offer(total_bytes: u64) -> TransferOffer {
    TransferOffer {
        version: PROTOCOL_VERSION_V1,
        transfer_id: TransferId([0x42; 16]),
        file_name: "report.pdf".into(),
        total_bytes,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    }
}

#[test]
fn test_transfer_cde_roundtrip_and_offer_commitment_binding() {
    let h_id = [0x11; 32];
    let offer = sample_offer(1024 * 1024);
    let msg = TransferMessage::Offer(offer.clone());

    let b1 = encode_cde_bounded(&msg, MAX_CONTROL_FRAME_BYTES).unwrap();
    let b2 = encode_cde_bounded(&msg, MAX_CONTROL_FRAME_BYTES).unwrap();
    assert_eq!(b1, b2, "CDE encoding must be byte-for-byte deterministic");

    let decoded: TransferMessage = decode_bounded(&b1, MAX_CONTROL_FRAME_BYTES).unwrap();
    assert_eq!(decoded, msg);

    let c1 = transfer_offer_commitment(&h_id, &offer).unwrap();
    assert!(verify_offer_commitment(&h_id, &offer, &c1).is_ok());

    // Binding to H_id: different session transcript MUST reject commitment.
    let other_h_id = [0x22; 32];
    assert!(verify_offer_commitment(&other_h_id, &offer, &c1).is_err());

    // Tampering with declared size or filename MUST reject commitment.
    let mut tampered = offer.clone();
    tampered.total_bytes += 1;
    assert!(verify_offer_commitment(&h_id, &tampered, &c1).is_err());

    // TransferDataHeader roundtrip & version bound.
    let hdr = TransferDataHeader {
        version: PROTOCOL_VERSION_V1,
        transfer_id: offer.transfer_id,
    };
    let hb = encode_cde_bounded(&hdr, MAX_TRANSFER_DATA_HEADER_BYTES).unwrap();
    let decoded_hdr: TransferDataHeader =
        decode_bounded(&hb, MAX_TRANSFER_DATA_HEADER_BYTES).unwrap();
    assert_eq!(decoded_hdr, hdr);
    assert!(decoded_hdr.validate_bounds().is_ok());
}

#[test]
fn test_transfer_malformed_and_oversized_frames_rejected() {
    // Unsupported offer version.
    let mut bad_ver = sample_offer(100);
    bad_ver.version = 2;
    assert!(bad_ver.validate_bounds().is_err());

    // Unsupported chunk_group_log.
    let mut bad_log = sample_offer(100);
    bad_log.chunk_group_log = 3;
    assert!(bad_log.validate_bounds().is_err());

    // Empty or oversized filename.
    let mut empty_name = sample_offer(100);
    empty_name.file_name.clear();
    assert!(empty_name.validate_bounds().is_err());

    let mut huge_name = sample_offer(100);
    huge_name.file_name = "a".repeat(256);
    assert!(huge_name.validate_bounds().is_err());

    // Oversized error detail string.
    let huge_err = TransferMessage::Error(TransferErrorFrame {
        transfer_id: None,
        code: ErrorCode::ProtocolViolation,
        detail: "x".repeat(MAX_TRANSFER_ERROR_DETAIL_BYTES + 1),
    });
    assert!(huge_err.validate_bounds().is_err());

    // Oversized / deeply nested / truncated CBOR rejected cleanly.
    let too_big = vec![0xA0; MAX_CONTROL_FRAME_BYTES + 1];
    assert!(decode_bounded::<TransferMessage>(&too_big, MAX_CONTROL_FRAME_BYTES).is_err());
    let mut deep = vec![0x81; 10];
    deep.push(0x00);
    assert!(decode_bounded::<ciborium::Value>(&deep, 512).is_err());
    assert!(decode_bounded::<TransferMessage>(&[0xA2, 0x65], 512).is_err());

    // TransferId hex parsing bounds.
    assert!(TransferId::from_hex("deadbeef").is_err());
    assert!(TransferId::from_hex(&"zz".repeat(16)).is_err());
    let id = TransferId([0xAB; 16]);
    assert_eq!(TransferId::from_hex(&id.to_hex()).unwrap(), id);
}

#[test]
fn test_happy_path_sender_and_receiver_fsms_stay_synchronized() {
    let h_id = [0x99; 32];
    let offer = sample_offer(64 * 1024);
    let bao_root = [0x77; 32];

    let mut sender = SenderTransferFsm::new(h_id, offer.clone()).unwrap();
    let mut receiver = ReceiverTransferFsm::new(h_id);

    let commitment = receiver.on_offer(offer.clone()).unwrap();
    assert_eq!(commitment, sender.offer_commitment());

    let accept = receiver.on_local_accept().unwrap();
    sender.on_accept(&accept).unwrap();

    // Valid monotonic PrepareProgress (>= 16 KiB step) accepted in AwaitingReady.
    receiver
        .on_prepare_progress(&TransferPrepareProgress {
            transfer_id: offer.transfer_id,
            hashed_bytes: 32 * 1024,
        })
        .unwrap();
    receiver
        .on_prepare_progress(&TransferPrepareProgress {
            transfer_id: offer.transfer_id,
            hashed_bytes: 64 * 1024,
        })
        .unwrap();

    let ready = sender.on_local_ready(bao_root).unwrap();
    receiver.on_ready(&ready).unwrap();

    let start = receiver.on_local_start().unwrap();
    sender.on_start(&start).unwrap();

    sender.on_stream_finished().unwrap();
    receiver.on_payload_verified().unwrap();

    let complete = receiver
        .on_durably_finalized(CompletionDurability::FullDirectoryAndFileSync)
        .unwrap();
    let reported = sender.on_complete(&complete).unwrap();
    assert_eq!(reported, CompletionDurability::FullDirectoryAndFileSync);

    assert_eq!(sender.phase(), TransferWirePhase::Completed);
    assert_eq!(receiver.phase(), TransferWirePhase::Completed);
}

#[test]
fn test_illegal_state_orderings_and_commitment_mismatches_rejected() {
    let h_id = [0x55; 32];
    let offer = sample_offer(100_000);
    let commitment = transfer_offer_commitment(&h_id, &offer).unwrap();
    let root = [0x33; 32];

    // Receiver: Ready before Accept MUST fail.
    let mut rx = ReceiverTransferFsm::new(h_id);
    rx.on_offer(offer.clone()).unwrap();
    let ready = TransferReady {
        transfer_id: offer.transfer_id,
        offer_commitment: commitment,
        bao_root: root,
        total_bytes: offer.total_bytes,
    };
    assert!(rx.on_ready(&ready).is_err());

    // Receiver: Duplicate Offer MUST fail.
    assert!(rx.on_offer(offer.clone()).is_err());

    // Receiver: PrepareProgress backwards / below minimum step / > total_bytes MUST fail.
    rx.on_local_accept().unwrap();
    assert!(
        rx.on_prepare_progress(&TransferPrepareProgress {
            transfer_id: offer.transfer_id,
            hashed_bytes: 100, // < 16 KiB and < total_bytes
        })
        .is_err()
    );
    rx.on_prepare_progress(&TransferPrepareProgress {
        transfer_id: offer.transfer_id,
        hashed_bytes: 32 * 1024,
    })
    .unwrap();
    assert!(
        rx.on_prepare_progress(&TransferPrepareProgress {
            transfer_id: offer.transfer_id,
            hashed_bytes: 32 * 1024, // non-increasing
        })
        .is_err()
    );
    assert!(
        rx.on_prepare_progress(&TransferPrepareProgress {
            transfer_id: offer.transfer_id,
            hashed_bytes: offer.total_bytes + 1,
        })
        .is_err()
    );

    // Receiver: Ready with mismatched total_bytes or bad offer_commitment MUST fail.
    let mut bad_ready = ready.clone();
    bad_ready.total_bytes += 1;
    assert!(rx.on_ready(&bad_ready).is_err());
    let mut bad_commit = ready.clone();
    bad_commit.offer_commitment[0] ^= 0xFF;
    assert!(rx.on_ready(&bad_commit).is_err());

    // Receiver: Complete before Streaming/Finalizing MUST fail.
    assert!(
        rx.on_durably_finalized(CompletionDurability::FullDirectoryAndFileSync)
            .is_err()
    );

    // Sender: Start before Ready, Complete before FIN, or tampered Complete root/commitment MUST fail.
    let mut tx = SenderTransferFsm::new(h_id, offer.clone()).unwrap();
    assert!(
        tx.on_start(&TransferStart {
            transfer_id: offer.transfer_id
        })
        .is_err()
    );
    tx.on_accept(&TransferAccept {
        transfer_id: offer.transfer_id,
    })
    .unwrap();
    let _ = tx.on_local_ready(root).unwrap();
    tx.on_start(&TransferStart {
        transfer_id: offer.transfer_id,
    })
    .unwrap();
    // Complete before stream_finished -> error.
    let good_complete = TransferComplete {
        transfer_id: offer.transfer_id,
        offer_commitment: commitment,
        final_bytes: offer.total_bytes,
        bao_root: root,
        durability: CompletionDurability::FileFlushedDirectorySyncUnavailable,
    };
    assert!(tx.on_complete(&good_complete).is_err());
    tx.on_stream_finished().unwrap();

    let mut bad_root = good_complete.clone();
    bad_root.bao_root[0] ^= 0x01;
    assert!(tx.on_complete(&bad_root).is_err());

    let mut bad_bytes = good_complete.clone();
    bad_bytes.final_bytes -= 1;
    assert!(tx.on_complete(&bad_bytes).is_err());

    // Reject & Cancel terminal transitions cannot be re-entered.
    let mut tx2 = SenderTransferFsm::new(h_id, offer.clone()).unwrap();
    tx2.on_reject(&TransferReject {
        transfer_id: offer.transfer_id,
        reason: TransferRejectReason::UserDeclined,
    })
    .unwrap();
    assert!(
        tx2.on_remote_cancel(&TransferCancel {
            transfer_id: offer.transfer_id,
            reason: TransferCancelReason::UserCancelled,
        })
        .is_err()
    );
}

#[test]
fn test_p1_01_completion_durability_wire_version_mapping() {
    use CompletionDurability::*;
    assert_eq!(
        FullDirectoryAndFileSync.for_wire_protocol_version(PROTOCOL_VERSION_V1),
        FullDirectoryAndFileSync
    );
    assert_eq!(
        FileFlushedDirectorySyncUnavailable.for_wire_protocol_version(PROTOCOL_VERSION_V1),
        FileFlushedDirectorySyncUnavailable
    );
    assert_eq!(
        DirectoryAndFileSyncedWithoutFullBarrier.for_wire_protocol_version(PROTOCOL_VERSION_V1),
        FileFlushedDirectorySyncUnavailable
    );
    assert_eq!(
        DirectoryAndFileSyncedWithoutFullBarrier.for_wire_protocol_version(PROTOCOL_VERSION_V2),
        DirectoryAndFileSyncedWithoutFullBarrier
    );

    let h_id = [0x61; 32];
    let offer = sample_offer(1024);
    let root = [0x62; 32];
    for (ver, expected) in [
        (PROTOCOL_VERSION_V1, FileFlushedDirectorySyncUnavailable),
        (
            PROTOCOL_VERSION_V2,
            DirectoryAndFileSyncedWithoutFullBarrier,
        ),
    ] {
        let mut rx = ReceiverTransferFsm::new(h_id);
        let c = rx.on_offer(offer.clone()).unwrap();
        let _ = rx.on_local_accept().unwrap();
        rx.on_ready(&TransferReady {
            transfer_id: offer.transfer_id,
            offer_commitment: c,
            bao_root: root,
            total_bytes: 1024,
        })
        .unwrap();
        let _ = rx.on_local_start().unwrap();
        rx.on_payload_verified().unwrap();
        let complete = rx
            .on_durably_finalized_for_version(DirectoryAndFileSyncedWithoutFullBarrier, ver)
            .unwrap();
        assert_eq!(complete.durability, expected);
    }
}
