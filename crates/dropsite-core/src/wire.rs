use std::time::Duration;

use dropsite_identity::{DeviceCertificate, LocalIdentity, SecretBytes};
use dropsite_protocol::folder_resume::EXT_CAP_FOLDER_RESUME_V1;
use dropsite_protocol::{
    Capability, EXT_CAP_FILE_RESUME_V1, EXT_CAP_FOLDER_TRANSFER_V1, ExtCapabilitiesV2,
    HandshakeRole, IdentityHello, IdentityProof, MAX_HANDSHAKE_FRAME_BYTES, PROTOCOL_VERSION_V1,
    PROTOCOL_VERSION_V2, ProtocolError, STREAM_KIND_HANDSHAKE, identity_transcript_hash,
    negotiate_protocol_version, sign_identity_proof, v2_session_transcript_hash,
    verify_identity_proof,
};
use dropsite_transport::{IrohConnection, TransportPrincipal};
use rand::RngCore;
use rand::rngs::OsRng;

use crate::CoreError;
use crate::config::{FILE_RESUME_SUPPORTED, FOLDER_TRANSFER_SUPPORTED};

pub use crate::wire_io::{
    connect_ticket_with_timeout, open_bi_with_timeout, read_canonical_cbor_frame,
    read_canonical_cbor_frame_with_timeout, read_cbor_frame, read_cbor_frame_with_timeout,
    read_framed_prefix_and_canonical_with_timeout, read_stream_kind, read_stream_kind_with_timeout,
    write_cbor_frame, write_cbor_frame_with_timeout, write_stream_kind,
    write_stream_kind_with_timeout,
};

/// Local handshake advertisement policy controlling v1/v2 version & capability negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakePolicy {
    pub advertise_single_file_transfer: bool,
    pub(crate) advertise_folder_transfer: bool,
    pub(crate) advertise_folder_resume: bool,
    pub(crate) advertise_file_resume: bool,
    pub enable_protocol_v2: bool,
}

impl HandshakePolicy {
    /// Protocol v2 policy bound to compile-time `FOLDER_TRANSFER_SUPPORTED` (`P1-06`).
    pub fn v2(advertise_single_file_transfer: bool) -> Self {
        Self::v2_with_caps(advertise_single_file_transfer, FOLDER_TRANSFER_SUPPORTED)
    }

    pub fn v2_with_caps(single_file: bool, folder: bool) -> Self {
        Self {
            advertise_single_file_transfer: single_file,
            advertise_folder_transfer: folder && FOLDER_TRANSFER_SUPPORTED,
            advertise_folder_resume: false,
            advertise_file_resume: false,
            enable_protocol_v2: true,
        }
    }

    pub fn v1_only(advertise_single_file_transfer: bool) -> Self {
        Self {
            advertise_single_file_transfer,
            advertise_folder_transfer: false,
            advertise_folder_resume: false,
            advertise_file_resume: false,
            enable_protocol_v2: false,
        }
    }

    pub fn advertises_folder_transfer(&self) -> bool {
        self.advertise_folder_transfer
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedPeerSession {
    pub remote_cert: DeviceCertificate,
    /// Authoritative session transcript hash (`H_id` on v1; `H_session` binding `ExtCapabilitiesV2` on v2+).
    pub h_id: [u8; 32],
    pub negotiated_version: u16,
    pub remote_caps: Vec<Capability>,
    pub local_ext_caps: ExtCapabilitiesV2,
    pub remote_ext_caps: ExtCapabilitiesV2,
}

impl VerifiedPeerSession {
    /// Returns `true` only when BOTH local and remote peers negotiated `PROTOCOL_VERSION_V2+`
    /// and mutually advertised `EXT_CAP_FOLDER_TRANSFER_V1` in this handshake (`P1-06`).
    pub fn supports_folder_transfer(&self) -> bool {
        self.negotiated_version >= PROTOCOL_VERSION_V2
            && self.local_ext_caps.contains(EXT_CAP_FOLDER_TRANSFER_V1)
            && self.remote_ext_caps.contains(EXT_CAP_FOLDER_TRANSFER_V1)
    }

    pub fn supports_file_resume(&self) -> bool {
        self.negotiated_version >= PROTOCOL_VERSION_V2
            && self.local_ext_caps.contains(EXT_CAP_FILE_RESUME_V1)
            && self.remote_ext_caps.contains(EXT_CAP_FILE_RESUME_V1)
    }

    pub fn supports_folder_resume(&self) -> bool {
        self.supports_folder_transfer()
            && self.local_ext_caps.contains(EXT_CAP_FOLDER_RESUME_V1)
            && self.remote_ext_caps.contains(EXT_CAP_FOLDER_RESUME_V1)
    }
}

pub async fn run_identity_handshake(
    conn: &IrohConnection,
    local_tp: TransportPrincipal,
    local_id: &LocalIdentity,
    role: HandshakeRole,
) -> Result<VerifiedPeerSession, CoreError> {
    run_identity_handshake_with_policy(conn, local_tp, local_id, role, HandshakePolicy::v2(false))
        .await
}

pub async fn run_identity_handshake_with_timeout(
    conn: &IrohConnection,
    local_tp: TransportPrincipal,
    local_id: &LocalIdentity,
    role: HandshakeRole,
    advertise_single_file_transfer: bool,
    deadline: Duration,
) -> Result<VerifiedPeerSession, CoreError> {
    run_identity_handshake_with_policy_timeout(
        conn,
        local_tp,
        local_id,
        role,
        HandshakePolicy::v2(advertise_single_file_transfer),
        deadline,
    )
    .await
}

pub async fn run_identity_handshake_with_policy_timeout(
    conn: &IrohConnection,
    local_tp: TransportPrincipal,
    local_id: &LocalIdentity,
    role: HandshakeRole,
    policy: HandshakePolicy,
    deadline: Duration,
) -> Result<VerifiedPeerSession, CoreError> {
    tokio::time::timeout(
        deadline,
        run_identity_handshake_with_policy(conn, local_tp, local_id, role, policy),
    )
    .await
    .map_err(|_| {
        conn.close(5, b"handshake-timeout");
        CoreError::TimedOut("identity handshake timed out".into())
    })?
}

pub async fn run_identity_handshake_with_caps(
    conn: &IrohConnection,
    local_tp: TransportPrincipal,
    local_id: &LocalIdentity,
    role: HandshakeRole,
    advertise_single_file_transfer: bool,
) -> Result<VerifiedPeerSession, CoreError> {
    run_identity_handshake_with_policy(
        conn,
        local_tp,
        local_id,
        role,
        HandshakePolicy::v2(advertise_single_file_transfer),
    )
    .await
}

/// Run the 1-RTT session-bound `IdentityHandshake` (`PROTOCOL.md` §3 & §3.1, `INV-SEC-02`).
/// Never falls back to v1 after a failed v2 authentication attempt.
pub async fn run_identity_handshake_with_policy(
    conn: &IrohConnection,
    local_tp: TransportPrincipal,
    local_id: &LocalIdentity,
    role: HandshakeRole,
    policy: HandshakePolicy,
) -> Result<VerifiedPeerSession, CoreError> {
    let (mut send, mut recv) = match role {
        HandshakeRole::Initiator => {
            let (mut s, r) = conn.open_bi().await?;
            write_stream_kind(&mut s, STREAM_KIND_HANDSHAKE).await?;
            (s, r)
        }
        HandshakeRole::Responder => {
            let (s, mut r) = conn.accept_bi().await?;
            let kind = read_stream_kind(&mut r).await?;
            if kind != STREAM_KIND_HANDSHAKE {
                return Err(ProtocolError::Violation(format!(
                    "expected handshake stream kind {STREAM_KIND_HANDSHAKE}, got {kind}"
                ))
                .into());
            }
            (s, r)
        }
    };

    let tls_raw = conn.export_keying_material(b"dropsite-v1-identity-bind", &[])?;
    let tls_secret = SecretBytes::new(tls_raw.to_vec());

    // Keep IdentityHello.version = 1 and supported_caps frozen to M1.2 variants (P1-01).
    let mut supported_caps = vec![Capability::PairingV1, Capability::StatusPingV1];
    if policy.advertise_single_file_transfer {
        supported_caps.push(Capability::SingleFileTransferV1);
    }
    let supported_versions = if policy.enable_protocol_v2 {
        vec![PROTOCOL_VERSION_V1, PROTOCOL_VERSION_V2]
    } else {
        vec![PROTOCOL_VERSION_V1]
    };

    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let my_hello = IdentityHello {
        version: PROTOCOL_VERSION_V1,
        role,
        supported_versions,
        supported_caps,
        nonce,
        cert: local_id.certificate().clone(),
    };

    let peer_hello: IdentityHello = match role {
        HandshakeRole::Initiator => {
            write_cbor_frame(&mut send, &my_hello, MAX_HANDSHAKE_FRAME_BYTES).await?;
            read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await?
        }
        HandshakeRole::Responder => {
            let ph = read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await?;
            write_cbor_frame(&mut send, &my_hello, MAX_HANDSHAKE_FRAME_BYTES).await?;
            ph
        }
    };

    if peer_hello.role != role.opposite() {
        return Err(ProtocolError::Violation("handshake role collision".into()).into());
    }
    let negotiated_version =
        negotiate_protocol_version(&my_hello.supported_versions, &peer_hello.supported_versions)?;

    let remote_tp = conn.remote_principal();
    let (init_tp, resp_tp, init_hello, resp_hello) = match role {
        HandshakeRole::Initiator => (local_tp, remote_tp, &my_hello, &peer_hello),
        HandshakeRole::Responder => (remote_tp, local_tp, &peer_hello, &my_hello),
    };
    let tls_arr: [u8; 32] = tls_secret
        .as_bytes()
        .try_into()
        .map_err(|_| ProtocolError::CryptoFailed("invalid tls exporter length".into()))?;
    let h_id_base = identity_transcript_hash(
        negotiated_version,
        init_tp.as_bytes(),
        resp_tp.as_bytes(),
        init_hello,
        resp_hello,
        &tls_arr,
    )?;

    let my_proof = sign_identity_proof(local_id, role, &h_id_base);
    let peer_proof: IdentityProof = match role {
        HandshakeRole::Initiator => {
            write_cbor_frame(&mut send, &my_proof, MAX_HANDSHAKE_FRAME_BYTES).await?;
            read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await?
        }
        HandshakeRole::Responder => {
            let pp = read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await?;
            write_cbor_frame(&mut send, &my_proof, MAX_HANDSHAKE_FRAME_BYTES).await?;
            pp
        }
    };
    verify_identity_proof(&peer_hello, &peer_proof, role.opposite(), &h_id_base)?;

    let (h_session, local_ext_caps, remote_ext_caps) = if negotiated_version >= PROTOCOL_VERSION_V2
    {
        let mut my_caps = Vec::new();
        if policy.advertise_file_resume && FILE_RESUME_SUPPORTED {
            my_caps.push(EXT_CAP_FILE_RESUME_V1.to_owned());
        }
        if policy.advertise_folder_transfer && FOLDER_TRANSFER_SUPPORTED {
            my_caps.push(EXT_CAP_FOLDER_TRANSFER_V1.to_owned());
        }
        #[cfg(test)]
        if policy.advertise_folder_resume {
            my_caps.push(EXT_CAP_FOLDER_RESUME_V1.to_owned());
        }
        my_caps.sort_unstable();
        let my_ext = ExtCapabilitiesV2 { caps: my_caps };
        let peer_ext: ExtCapabilitiesV2 = match role {
            HandshakeRole::Initiator => {
                write_cbor_frame(&mut send, &my_ext, MAX_HANDSHAKE_FRAME_BYTES).await?;
                read_canonical_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await?
            }
            HandshakeRole::Responder => {
                let pe = read_canonical_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await?;
                write_cbor_frame(&mut send, &my_ext, MAX_HANDSHAKE_FRAME_BYTES).await?;
                pe
            }
        };
        peer_ext.validate_bounds()?;
        let (init_ext, resp_ext) = match role {
            HandshakeRole::Initiator => (&my_ext, &peer_ext),
            HandshakeRole::Responder => (&peer_ext, &my_ext),
        };
        let hs = v2_session_transcript_hash(&h_id_base, init_ext, resp_ext)?;
        (hs, my_ext, peer_ext)
    } else {
        (
            h_id_base,
            ExtCapabilitiesV2::default(),
            ExtCapabilitiesV2::default(),
        )
    };
    let _ = send.finish();

    tracing::info!(
        peer_device = %peer_hello.cert.device_id.short_hex(),
        version = negotiated_version,
        "identity handshake verified"
    );
    Ok(VerifiedPeerSession {
        remote_cert: peer_hello.cert,
        h_id: h_session,
        negotiated_version,
        remote_caps: peer_hello.supported_caps,
        local_ext_caps,
        remote_ext_caps,
    })
}
