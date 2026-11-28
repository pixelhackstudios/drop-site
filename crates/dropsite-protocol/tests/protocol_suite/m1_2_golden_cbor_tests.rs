use dropsite_identity::{DeviceCertificate, DeviceId, UserId};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, Capability, HandshakeRole, IdentityHello, MAX_CBOR_COLLECTION_ITEMS,
    MAX_CONTROL_FRAME_BYTES, MAX_HANDSHAKE_FRAME_BYTES, PROTOCOL_VERSION_V1, PairCommit,
    ProtocolError, TransferId, TransferMessage, TransferOffer, decode_bounded,
    decode_canonical_bounded, encode_cde_bounded,
};
use serde::{Deserialize, Serialize};

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Golden deterministic byte vectors locking existing M1.1/M1.2 RFC 8949 §4.2.3 length-first
/// map-key encodings so protocol changes can never silently drift M1.2 wire compatibility.
#[test]
fn test_m1_2_golden_cbor_vectors_unchanged() {
    let offer = TransferOffer {
        version: PROTOCOL_VERSION_V1,
        transfer_id: TransferId([0x42; 16]),
        file_name: "report.pdf".into(),
        total_bytes: 1024,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let offer_bytes = encode_cde_bounded(&offer, MAX_CONTROL_FRAME_BYTES).unwrap();
    // Map keys sorted by RFC 8949 §4.2.3 length-first then lexicographical:
    // "version" (7), "file_name" (9), "total_bytes" (11), "transfer_id" (11), "chunk_group_log" (15).
    assert_eq!(
        to_hex(&offer_bytes),
        "a5\
         6776657273696f6e01\
         6966696c655f6e616d656a7265706f72742e706466\
         6b746f74616c5f6279746573190400\
         6b7472616e736665725f69645042424242424242424242424242424242\
         6f6368756e6b5f67726f75705f6c6f6704"
    );
    let roundtrip: TransferOffer =
        decode_canonical_bounded(&offer_bytes, MAX_CONTROL_FRAME_BYTES).unwrap();
    assert_eq!(roundtrip, offer);

    let commit = PairCommit {
        pair_session_id: [0x11; 16],
        commit_i: [0x22; 32],
    };
    let commit_bytes = encode_cde_bounded(&commit, MAX_HANDSHAKE_FRAME_BYTES).unwrap();
    // "commit_i" (8) precedes "pair_session_id" (15).
    assert_eq!(
        to_hex(&commit_bytes),
        "a2\
         68636f6d6d69745f6958202222222222222222222222222222222222222222222222222222222222222222\
         6f706169725f73657373696f6e5f69645011111111111111111111111111111111"
    );
    let msg_bytes = encode_cde_bounded(
        &TransferMessage::Offer(offer.clone()),
        MAX_CONTROL_FRAME_BYTES,
    )
    .unwrap();
    assert_eq!(
        decode_canonical_bounded::<TransferMessage>(&msg_bytes, MAX_CONTROL_FRAME_BYTES).unwrap(),
        TransferMessage::Offer(offer)
    );

    // P2: Deterministic golden byte vectors for M1.1/M1.2 DeviceCertificate and IdentityHello.
    let cert = DeviceCertificate {
        cert_version: 1,
        user_id: UserId::from_ed25519_bytes([0x31; 32]),
        device_id: DeviceId::from_ed25519_bytes([0x32; 32]),
        device_label: "Studio".into(),
        issued_at_unix: 1_700_000_000,
        epoch: 1,
        user_sig: vec![0x33; 64],
    };
    let cert_bytes = encode_cde_bounded(&cert, MAX_HANDSHAKE_FRAME_BYTES).unwrap();
    let expected_cert_hex = format!(
        "a7\
         6565706f636801\
         67757365725f6964a263616c6701636b65795820{}\
         68757365725f7369675840{}\
         696465766963655f6964a263616c6701636b65795820{}\
         6c636572745f76657273696f6e01\
         6c6465766963655f6c6162656c6653747564696f\
         6e6973737565645f61745f756e69781a6553f100",
        "31".repeat(32),
        "33".repeat(64),
        "32".repeat(32),
    );
    assert_eq!(to_hex(&cert_bytes), expected_cert_hex);
    assert_eq!(
        decode_canonical_bounded::<DeviceCertificate>(&cert_bytes, MAX_HANDSHAKE_FRAME_BYTES)
            .unwrap(),
        cert
    );

    let hello = IdentityHello {
        version: PROTOCOL_VERSION_V1,
        role: HandshakeRole::Initiator,
        supported_versions: vec![PROTOCOL_VERSION_V1],
        supported_caps: vec![Capability::PairingV1, Capability::StatusPingV1],
        nonce: [0x44; 32],
        cert,
    };
    let hello_bytes = encode_cde_bounded(&hello, MAX_HANDSHAKE_FRAME_BYTES).unwrap();
    let expected_hello_hex = format!(
        "a6\
         6463657274{expected_cert_hex}\
         64726f6c6569496e69746961746f72\
         656e6f6e63655820{}\
         6776657273696f6e01\
         6e737570706f727465645f63617073826950616972696e6756316c53746174757350696e675631\
         72737570706f727465645f76657273696f6e738101",
        "44".repeat(32),
    );
    assert_eq!(to_hex(&hello_bytes), expected_hello_hex);
    assert_eq!(
        decode_canonical_bounded::<IdentityHello>(&hello_bytes, MAX_HANDSHAKE_FRAME_BYTES).unwrap(),
        hello
    );
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SmallRecord {
    a: u64,
    bb: u64,
}

#[test]
fn test_canonical_cbor_enforces_preflight_depth_collection_trailing_dups_and_noncanonical() {
    // 1. Deeply nested CBOR (100 nested arrays) rejected in zero-alloc preflight.
    let mut deep = vec![0x81u8; 100];
    deep.push(0x00);
    assert!(matches!(
        decode_bounded::<ciborium::Value>(&deep, 1024),
        Err(ProtocolError::DepthLimitExceeded { .. })
    ));
    // Boundary: 9 nested arrays (> MAX_CBOR_NESTING_DEPTH = 8) rejected.
    let mut depth9 = vec![0x81u8; 9];
    depth9.push(0x00);
    assert!(matches!(
        decode_bounded::<ciborium::Value>(&depth9, 1024),
        Err(ProtocolError::DepthLimitExceeded { .. })
    ));

    // 2. P1-05: Hostile giant declared array/map/bytes headers rejected in zero-alloc preflight
    // BEFORE `ciborium::Value` allocates.
    let hostile_giant_array = [0x9Au8, 0x00, 0x01, 0x00, 0x00]; // declares 65,536 items
    assert!(decode_bounded::<ciborium::Value>(&hostile_giant_array, 64).is_err());
    assert!(decode_canonical_bounded::<SmallRecord>(&hostile_giant_array, 64).is_err());

    let hostile_giant_bytes = [0x5Au8, 0x40, 0x00, 0x00, 0x00]; // declares 1 GiB byte string
    assert!(decode_bounded::<ciborium::Value>(&hostile_giant_bytes, 64).is_err());

    // Definite array exceeding MAX_CBOR_COLLECTION_ITEMS (1,025 tiny 1-byte items).
    let mut big_arr = vec![0x99u8];
    let count = (MAX_CBOR_COLLECTION_ITEMS + 1) as u16;
    big_arr.extend_from_slice(&count.to_be_bytes());
    big_arr.resize(big_arr.len() + count as usize, 0x00);
    assert!(decode_bounded::<ciborium::Value>(&big_arr, 8192).is_err());

    // Indefinite array exceeding MAX_CBOR_COLLECTION_ITEMS rejected in preflight.
    let mut big_indef = Vec::with_capacity(MAX_CBOR_COLLECTION_ITEMS + 3);
    big_indef.push(0x9F);
    big_indef.resize(1 + MAX_CBOR_COLLECTION_ITEMS + 1, 0x00);
    big_indef.push(0xFF);
    assert!(decode_bounded::<ciborium::Value>(&big_indef, 8192).is_err());

    // 3. Trailing garbage bytes after a valid CBOR item rejected.
    let valid = encode_cde_bounded(&SmallRecord { a: 1, bb: 2 }, 256).unwrap();
    let mut with_trailing = valid.clone();
    with_trailing.push(0x00);
    assert!(decode_bounded::<SmallRecord>(&with_trailing, 256).is_err());
    assert!(decode_canonical_bounded::<SmallRecord>(&with_trailing, 256).is_err());

    // 4. Non-canonical integer encoding (2-byte 0x18 0x01 for value 1) rejected.
    let non_canon_int = [0xA2, 0x61, b'a', 0x18, 0x01, 0x62, b'b', b'b', 0x02];
    assert!(decode_canonical_bounded::<SmallRecord>(&non_canon_int, 256).is_err());

    // 5. Unsorted map keys ("bb" before "a") rejected.
    let unsorted_keys = [0xA2, 0x62, b'b', b'b', 0x02, 0x61, b'a', 0x01];
    assert!(decode_canonical_bounded::<SmallRecord>(&unsorted_keys, 256).is_err());

    // 6. Duplicate map keys rejected.
    let dup_keys = [
        0xA3, 0x61, b'a', 0x01, 0x61, b'a', 0x01, 0x62, b'b', b'b', 0x02,
    ];
    assert!(decode_canonical_bounded::<SmallRecord>(&dup_keys, 256).is_err());

    // 7. Unknown extra struct field rejected by canonical round-trip check.
    let extra_field = [
        0xA3, 0x61, b'a', 0x01, 0x62, b'b', b'b', 0x02, 0x63, b'x', b'x', b'x', 0x03,
    ];
    assert!(decode_canonical_bounded::<SmallRecord>(&extra_field, 256).is_err());

    // 8. Indefinite-length map rejected in preflight in canonical mode.
    let indef_map = [0xBF, 0x61, b'a', 0x01, 0x62, b'b', b'b', 0x02, 0xFF];
    assert!(decode_canonical_bounded::<SmallRecord>(&indef_map, 256).is_err());
}
