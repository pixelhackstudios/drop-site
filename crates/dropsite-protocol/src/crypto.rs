use std::fmt;

use dropsite_identity::{LocalIdentity, verify_certificate};
use ed25519_dalek::{Signature, Verifier};
use subtle::ConstantTimeEq;

use crate::cbor::encode_cde_bounded;
use crate::messages::{ExtCapabilitiesV2, HandshakeRole, IdentityHello, IdentityProof};
use crate::{DROPSITE_ALPN, MAX_HANDSHAKE_FRAME_BYTES, ProtocolError};

/// 6-digit Short Authentication String (`000000`–`999999`) with redacted `Debug` (`INV-OBS-01`).
/// Explicit `display_for_user()` is intended exclusively for user-facing confirmation UI/CLI.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SasCode(u32);

impl SasCode {
    pub fn as_u32(self) -> u32 {
        self.0
    }

    pub fn display_for_user(self) -> String {
        format!("{:06}", self.0)
    }
}

impl fmt::Debug for SasCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SasCode([REDACTED])")
    }
}

/// Canonical role-bound `IdentityHandshake` transcript hash (`H_id`),
/// cryptographically binding ALPN, negotiated version, both transport principals,
/// both `IdentityHello` payloads (versions, caps, nonces, certificates), and TLS 1.3 exporter.
pub fn identity_transcript_hash(
    negotiated_version: u16,
    initiator_transport_principal: &[u8],
    responder_transport_principal: &[u8],
    initiator_hello: &IdentityHello,
    responder_hello: &IdentityHello,
    tls_exporter_32: &[u8; 32],
) -> Result<[u8; 32], ProtocolError> {
    if initiator_hello.role != HandshakeRole::Initiator
        || responder_hello.role != HandshakeRole::Responder
    {
        return Err(ProtocolError::Violation(
            "identity transcript requires distinct Initiator and Responder roles".into(),
        ));
    }
    let bytes = encode_cde_bounded(
        &(
            serde_bytes::Bytes::new(DROPSITE_ALPN),
            negotiated_version,
            serde_bytes::Bytes::new(initiator_transport_principal),
            serde_bytes::Bytes::new(responder_transport_principal),
            initiator_hello,
            responder_hello,
            serde_bytes::Bytes::new(tls_exporter_32),
        ),
        MAX_HANDSHAKE_FRAME_BYTES * 2,
    )?;
    Ok(blake3::derive_key("dropsite-v1-id-transcript", &bytes))
}

/// Session transcript binding `H_id` with both peers' negotiated `ExtCapabilitiesV2` on v2+ sessions.
/// Used for all downstream session bindings (pairing, single-file & folder offers, `WireTransferKey`).
pub fn v2_session_transcript_hash(
    h_id_base: &[u8; 32],
    initiator_ext_caps: &ExtCapabilitiesV2,
    responder_ext_caps: &ExtCapabilitiesV2,
) -> Result<[u8; 32], ProtocolError> {
    initiator_ext_caps.validate_bounds()?;
    responder_ext_caps.validate_bounds()?;
    let bytes = encode_cde_bounded(
        &(
            serde_bytes::Bytes::new(h_id_base),
            initiator_ext_caps,
            responder_ext_caps,
        ),
        MAX_HANDSHAKE_FRAME_BYTES * 2,
    )?;
    Ok(blake3::derive_key("dropsite-v2-session-transcript", &bytes))
}

fn device_pop_bytes(role: HandshakeRole, h_id: &[u8; 32]) -> Vec<u8> {
    let mut msg = b"dropsite-v1-device-pop".to_vec();
    msg.push(role.as_byte());
    msg.extend_from_slice(h_id);
    msg
}

pub fn sign_identity_proof(
    local: &LocalIdentity,
    role: HandshakeRole,
    h_id: &[u8; 32],
) -> IdentityProof {
    let msg = device_pop_bytes(role, h_id);
    let sig = local.sign_device_message(&msg);
    IdentityProof {
        role,
        device_sig: sig.to_vec(),
    }
}

/// Verify remote `DeviceCertificate` AND Ed25519 proof-of-possession bound to `h_id`.
pub fn verify_identity_proof(
    remote_hello: &IdentityHello,
    remote_proof: &IdentityProof,
    expected_role: HandshakeRole,
    h_id: &[u8; 32],
) -> Result<(), ProtocolError> {
    if remote_hello.role != expected_role || remote_proof.role != expected_role {
        return Err(ProtocolError::Violation(
            "role mismatch in identity proof".into(),
        ));
    }
    let device_vk = verify_certificate(&remote_hello.cert)?;
    let sig_arr: [u8; 64] = remote_proof
        .device_sig
        .as_slice()
        .try_into()
        .map_err(|_| ProtocolError::CryptoFailed("invalid Ed25519 proof length".into()))?;
    let msg = device_pop_bytes(expected_role, h_id);
    device_vk
        .verify(&msg, &Signature::from_bytes(&sig_arr))
        .map_err(|e| ProtocolError::CryptoFailed(format!("DeviceId PoP failed: {e}")))?;
    Ok(())
}

/// Commit hash binding Initiator's secret `r_i` to `H_id` and `pair_session_id` before seeing `r_r`.
pub fn pair_commit_hash(
    h_id: &[u8; 32],
    pair_session_id: &[u8; 16],
    r_i: &[u8; 32],
) -> Result<[u8; 32], ProtocolError> {
    let bytes = encode_cde_bounded(
        &(
            serde_bytes::Bytes::new(h_id),
            serde_bytes::Bytes::new(pair_session_id),
            serde_bytes::Bytes::new(r_i),
        ),
        512,
    )?;
    Ok(blake3::derive_key("dropsite-v1-pair-commit", &bytes))
}

/// Constant-time verification of `PairReveal` against earlier `PairCommit`.
pub fn verify_pair_commit(
    h_id: &[u8; 32],
    pair_session_id: &[u8; 16],
    r_i: &[u8; 32],
    expected_commit: &[u8; 32],
) -> Result<(), ProtocolError> {
    let actual = pair_commit_hash(h_id, pair_session_id, r_i)?;
    if !bool::from(actual.ct_eq(expected_commit)) {
        return Err(ProtocolError::CryptoFailed(
            "PairReveal does not match PairCommit".into(),
        ));
    }
    Ok(())
}

/// Canonical pairing transcript hash `H_pair` after commitment opening succeeds.
pub fn pair_transcript_hash(
    h_id: &[u8; 32],
    pair_session_id: &[u8; 16],
    r_i: &[u8; 32],
    r_r: &[u8; 32],
) -> Result<[u8; 32], ProtocolError> {
    let bytes = encode_cde_bounded(
        &(
            serde_bytes::Bytes::new(h_id),
            serde_bytes::Bytes::new(pair_session_id),
            serde_bytes::Bytes::new(r_i),
            serde_bytes::Bytes::new(r_r),
        ),
        512,
    )?;
    Ok(blake3::derive_key("dropsite-v1-pair-transcript", &bytes))
}

/// Unbiased 6-digit SAS (`000000`–`999999`) via rejection sampling over `sas_exporter_32`.
pub fn derive_unbiased_sas_6digit(sas_exporter_32: &[u8; 32]) -> SasCode {
    const LIMIT: u32 = 4_294_000_000; // 4294 * 1_000_000 (exact multiple avoids modulo bias)
    let mut material = *sas_exporter_32;
    loop {
        for &chunk in material.as_chunks::<4>().0 {
            let val = u32::from_be_bytes(chunk);
            if val < LIMIT {
                return SasCode(val % 1_000_000);
            }
        }
        material = blake3::derive_key("dropsite-v1-sas-rehash", &material);
    }
}

/// Key-confirmation MAC sent inside `PairDecision::Accept`, bound to `sas_exporter_32`, `role`, and `H_pair`.
pub fn pair_confirm_mac(
    sas_exporter_32: &[u8; 32],
    role: HandshakeRole,
    h_pair: &[u8; 32],
) -> [u8; 32] {
    let mut msg = b"dropsite-v1-pair-confirm".to_vec();
    msg.push(role.as_byte());
    msg.extend_from_slice(h_pair);
    *blake3::keyed_hash(sas_exporter_32, &msg).as_bytes()
}

pub fn verify_pair_confirm_mac(
    sas_exporter_32: &[u8; 32],
    expected_peer_role: HandshakeRole,
    h_pair: &[u8; 32],
    received_mac: &[u8; 32],
) -> Result<(), ProtocolError> {
    let expected = pair_confirm_mac(sas_exporter_32, expected_peer_role, h_pair);
    if !bool::from(expected.ct_eq(received_mac)) {
        return Err(ProtocolError::CryptoFailed(
            "PairDecision confirmation MAC invalid".into(),
        ));
    }
    Ok(())
}
