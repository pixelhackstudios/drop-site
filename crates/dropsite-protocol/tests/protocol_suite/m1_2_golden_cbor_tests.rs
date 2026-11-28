use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, MAX_CBOR_COLLECTION_ITEMS, MAX_CONTROL_FRAME_BYTES,
    MAX_HANDSHAKE_FRAME_BYTES, PROTOCOL_VERSION_V1, PairCommit, ProtocolError, TransferId,
    TransferMessage, TransferOffer, decode_bounded, decode_canonical_bounded, encode_cde_bounded,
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
    let msg_bytes =
        encode_cde_bounded(&TransferMessage::Offer(offer.clone()), MAX_CONTROL_FRAME_BYTES)
            .unwrap();
    assert_eq!(
        decode_canonical_bounded::<TransferMessage>(&msg_bytes, MAX_CONTROL_FRAME_BYTES).unwrap(),
        TransferMessage::Offer(offer)
    );
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SmallRecord {
    a: u64,
    bb: u64,
}

#[test]
fn test_canonical_cbor_enforces_during_decode_recursion_trailing_dups_and_noncanonical() {
    // 1. Deeply nested CBOR (100 nested arrays) rejected DURING decode via recursion limit.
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

    // 2. Oversized collection item count (> MAX_CBOR_COLLECTION_ITEMS) rejected.
    let mut big_arr = vec![0x99u8]; // array with u16 length
    let count = (MAX_CBOR_COLLECTION_ITEMS + 1) as u16;
    big_arr.extend_from_slice(&count.to_be_bytes());
    big_arr.resize(big_arr.len() + count as usize, 0x00);
    assert!(decode_bounded::<ciborium::Value>(&big_arr, 8192).is_err());

    // 3. Trailing garbage bytes after a valid CBOR item rejected.
    let valid = encode_cde_bounded(&SmallRecord { a: 1, bb: 2 }, 256).unwrap();
    let mut with_trailing = valid.clone();
    with_trailing.push(0x00);
    assert!(decode_bounded::<SmallRecord>(&with_trailing, 256).is_err());
    assert!(decode_canonical_bounded::<SmallRecord>(&with_trailing, 256).is_err());

    // 4. Non-canonical integer encoding (2-byte 0x18 0x01 for value 1) rejected.
    // {"a": 1(non-canonical), "bb": 2}
    let non_canon_int = [0xA2, 0x61, b'a', 0x18, 0x01, 0x62, b'b', b'b', 0x02];
    assert!(decode_canonical_bounded::<SmallRecord>(&non_canon_int, 256).is_err());

    // 5. Unsorted map keys ("bb" before "a") rejected.
    let unsorted_keys = [0xA2, 0x62, b'b', b'b', 0x02, 0x61, b'a', 0x01];
    assert!(decode_canonical_bounded::<SmallRecord>(&unsorted_keys, 256).is_err());

    // 6. Duplicate map keys rejected.
    let dup_keys = [0xA3, 0x61, b'a', 0x01, 0x61, b'a', 0x01, 0x62, b'b', b'b', 0x02];
    assert!(decode_canonical_bounded::<SmallRecord>(&dup_keys, 256).is_err());

    // 7. Unknown extra struct field rejected by canonical round-trip check.
    let extra_field = [
        0xA3, 0x61, b'a', 0x01, 0x62, b'b', b'b', 0x02, 0x63, b'x', b'x', b'x', 0x03,
    ];
    assert!(decode_canonical_bounded::<SmallRecord>(&extra_field, 256).is_err());

    // 8. Indefinite-length map rejected by canonical round-trip check.
    let indef_map = [0xBF, 0x61, b'a', 0x01, 0x62, b'b', b'b', 0x02, 0xFF];
    assert!(decode_canonical_bounded::<SmallRecord>(&indef_map, 256).is_err());
}
