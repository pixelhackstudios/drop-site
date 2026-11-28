use dropsite_identity::LocalIdentity;
use dropsite_protocol::{
    Capability, HandshakeRole, IdentityHello, MAX_HANDSHAKE_FRAME_BYTES, PROTOCOL_VERSION_V1,
    decode_bounded, derive_unbiased_sas_6digit, encode_cde_bounded, identity_transcript_hash,
    pair_commit_hash, pair_confirm_mac, pair_transcript_hash, sign_identity_proof,
    verify_identity_proof, verify_pair_commit, verify_pair_confirm_mac,
};

fn make_hello(id: &LocalIdentity, role: HandshakeRole, nonce: [u8; 32]) -> IdentityHello {
    IdentityHello {
        version: PROTOCOL_VERSION_V1,
        role,
        supported_versions: vec![PROTOCOL_VERSION_V1],
        supported_caps: vec![Capability::PairingV1, Capability::StatusPingV1],
        nonce,
        cert: id.certificate().clone(),
    }
}

#[test]
fn test_hostile_cbor_oversize_depth_and_truncation_rejected() {
    let huge = vec![0xA0u8; MAX_HANDSHAKE_FRAME_BYTES + 1];
    assert!(decode_bounded::<IdentityHello>(&huge, MAX_HANDSHAKE_FRAME_BYTES).is_err());

    // Nest 12 CBOR arrays deep (exceeds MAX_CBOR_NESTING_DEPTH = 8).
    let mut deep = vec![0x81u8; 12];
    deep.push(0x00);
    assert!(decode_bounded::<ciborium::Value>(&deep, 1024).is_err());

    // Truncated garbage fails cleanly without panic.
    assert!(decode_bounded::<IdentityHello>(&[0xA5, 0x61, 0x61], 1024).is_err());

    // Deterministic CDE encoding produces identical bytes across calls.
    let id = LocalIdentity::generate("node-a").unwrap();
    let h = make_hello(&id, HandshakeRole::Initiator, [7u8; 32]);
    let b1 = encode_cde_bounded(&h, MAX_HANDSHAKE_FRAME_BYTES).unwrap();
    let b2 = encode_cde_bounded(&h, MAX_HANDSHAKE_FRAME_BYTES).unwrap();
    assert_eq!(b1, b2);
}

#[test]
fn test_stolen_cert_replay_role_collision_and_downgrade_rejected() {
    let alice = LocalIdentity::generate("alice").unwrap();
    let bob = LocalIdentity::generate("bob").unwrap();
    let eve = LocalIdentity::generate("eve").unwrap();
    let tls_exp = [0x11u8; 32];

    let h_a = make_hello(&alice, HandshakeRole::Initiator, [1u8; 32]);
    let h_b = make_hello(&bob, HandshakeRole::Responder, [2u8; 32]);
    let h_id = identity_transcript_hash(1, b"tp_a", b"tp_b", &h_a, &h_b, &tls_exp).unwrap();

    // Legitimate proofs verify.
    let proof_a = sign_identity_proof(&alice, HandshakeRole::Initiator, &h_id);
    assert!(verify_identity_proof(&h_a, &proof_a, HandshakeRole::Initiator, &h_id).is_ok());

    // 1. Stolen certificate: Eve presents Alice's valid cert, signs with Eve's DeviceId key -> REJECT.
    let eve_forged_proof = sign_identity_proof(&eve, HandshakeRole::Initiator, &h_id);
    assert!(
        verify_identity_proof(&h_a, &eve_forged_proof, HandshakeRole::Initiator, &h_id).is_err()
    );

    // 2. Cross-session replay: valid proof from session 1 replayed under session 2's TLS exporter -> REJECT.
    let tls_exp_2 = [0x22u8; 32];
    let h_id_2 = identity_transcript_hash(1, b"tp_a", b"tp_b", &h_a, &h_b, &tls_exp_2).unwrap();
    assert!(verify_identity_proof(&h_a, &proof_a, HandshakeRole::Initiator, &h_id_2).is_err());

    // 3. Downgrade tampering: active MITM strips a capability from Responder's hello -> proof fails.
    let mut downgraded_b = h_b.clone();
    downgraded_b.supported_caps.pop();
    let h_id_down =
        identity_transcript_hash(1, b"tp_a", b"tp_b", &h_a, &downgraded_b, &tls_exp).unwrap();
    assert!(verify_identity_proof(&h_a, &proof_a, HandshakeRole::Initiator, &h_id_down).is_err());

    // 4. Role collision rejected at transcript construction.
    let dup_role = make_hello(&bob, HandshakeRole::Initiator, [2u8; 32]);
    assert!(identity_transcript_hash(1, b"tp_a", b"tp_b", &h_a, &dup_role, &tls_exp).is_err());
}

#[test]
fn test_active_mitm_commitment_grinding_and_mac_replay_rejected() {
    let h_id = [0xAAu8; 32];
    let sid = [0xBBu8; 16];
    let r_i = [0x10u8; 32];
    let r_r = [0x20u8; 32];
    let sas_exp = [0x33u8; 32];

    let commit_i = pair_commit_hash(&h_id, &sid, &r_i).unwrap();
    assert!(verify_pair_commit(&h_id, &sid, &r_i, &commit_i).is_ok());

    // Active MITM sees r_r and tries to grind/substitute a different r_i' in PairReveal -> REJECT.
    let mut ground_r_i = r_i;
    ground_r_i[0] ^= 0x01;
    assert!(verify_pair_commit(&h_id, &sid, &ground_r_i, &commit_i).is_err());

    // Commitment bound to session ID & H_id: replaying commit across another session fails.
    let mut other_sid = sid;
    other_sid[0] ^= 0xFF;
    assert!(verify_pair_commit(&h_id, &other_sid, &r_i, &commit_i).is_err());

    // Valid transcript & confirmation MAC.
    let h_pair = pair_transcript_hash(&h_id, &sid, &r_i, &r_r).unwrap();
    let sas = derive_unbiased_sas_6digit(&sas_exp);
    assert!(sas.as_u32() < 1_000_000);
    assert!(format!("{sas:?}").contains("REDACTED"));

    let mac_init = pair_confirm_mac(&sas_exp, HandshakeRole::Initiator, &h_pair);
    assert!(
        verify_pair_confirm_mac(&sas_exp, HandshakeRole::Initiator, &h_pair, &mac_init).is_ok()
    );

    // Cross-role MAC reflection attack (MITM reflects Initiator's MAC back as Responder's MAC) -> REJECT.
    assert!(
        verify_pair_confirm_mac(&sas_exp, HandshakeRole::Responder, &h_pair, &mac_init).is_err()
    );

    // MITM modifying r_r produces different H_pair -> MAC rejected.
    let mut tampered_r_r = r_r;
    tampered_r_r[31] ^= 0x80;
    let h_pair_bad = pair_transcript_hash(&h_id, &sid, &r_i, &tampered_r_r).unwrap();
    assert!(
        verify_pair_confirm_mac(&sas_exp, HandshakeRole::Initiator, &h_pair_bad, &mac_init)
            .is_err()
    );
}
