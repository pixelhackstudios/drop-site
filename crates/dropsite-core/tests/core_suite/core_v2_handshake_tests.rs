use std::sync::Arc;

use dropsite_core::wire::{
    HandshakePolicy, VerifiedPeerSession, read_cbor_frame, run_identity_handshake_with_policy,
    write_cbor_frame, write_stream_kind,
};
use dropsite_core::{
    CoreConfig, FOLDER_TRANSFER_SUPPORTED, FileTrustStore, InterfacePolicy, LanTransportConfig,
    LocalIdentity, TrustStore, TrustedDeviceRecord, start_core_with_config,
};
use dropsite_protocol::{
    Capability, EXT_CAP_FOLDER_TRANSFER_V1, ErrorCode, ExtCapabilitiesV2, FolderMessage,
    HandshakeRole, IdentityHello, IdentityProof, MAX_CONTROL_FRAME_BYTES,
    MAX_HANDSHAKE_FRAME_BYTES, PROTOCOL_VERSION_V1, PROTOCOL_VERSION_V2,
    STREAM_KIND_FOLDER_CONTROL, STREAM_KIND_HANDSHAKE, identity_transcript_hash,
    sign_identity_proof,
};
use dropsite_transport::{ConnectionTicket, IrohEndpoint};

fn loopback_cfg() -> LanTransportConfig {
    LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    }
}

#[test]
fn test_p1_06_verified_session_supports_folder_transfer_requires_mutual_v2_caps() {
    const { assert!(FOLDER_TRANSFER_SUPPORTED) };
    assert!(
        CoreConfig::default()
            .handshake_policy()
            .advertises_folder_transfer()
    );
    assert!(HandshakePolicy::v2(true).advertises_folder_transfer());
    assert!(!HandshakePolicy::v2_with_caps(true, false).advertises_folder_transfer());
    assert!(!HandshakePolicy::v1_only(true).advertises_folder_transfer());

    let cert = LocalIdentity::generate("cap-check")
        .unwrap()
        .certificate()
        .clone();
    let with_folder = ExtCapabilitiesV2 {
        caps: vec![EXT_CAP_FOLDER_TRANSFER_V1.into()],
    };
    let empty = ExtCapabilitiesV2::default();

    let mk = |ver, local, remote| VerifiedPeerSession {
        remote_cert: cert.clone(),
        h_id: [0; 32],
        negotiated_version: ver,
        remote_caps: vec![],
        local_ext_caps: local,
        remote_ext_caps: remote,
    };
    assert!(
        mk(
            PROTOCOL_VERSION_V2,
            with_folder.clone(),
            with_folder.clone()
        )
        .supports_folder_transfer()
    );
    assert!(
        !mk(PROTOCOL_VERSION_V2, empty.clone(), with_folder.clone()).supports_folder_transfer()
    );
    assert!(
        !mk(PROTOCOL_VERSION_V2, with_folder.clone(), empty.clone()).supports_folder_transfer()
    );
    assert!(!mk(PROTOCOL_VERSION_V2, empty.clone(), empty.clone()).supports_folder_transfer());
    assert!(!mk(PROTOCOL_VERSION_V1, with_folder.clone(), with_folder).supports_folder_transfer());
}

#[tokio::test]
async fn test_v2_handshake_negotiation_default_folder_on_opt_out_and_v1_interop() {
    let id_a = LocalIdentity::generate("node-a").unwrap();
    let id_b = LocalIdentity::generate("node-b").unwrap();
    let id_b_off = LocalIdentity::generate("node-b-off").unwrap();
    let trust_b = Arc::new(FileTrustStore::ephemeral());
    let trust_b_off = Arc::new(FileTrustStore::ephemeral());
    let cert_a = id_a.certificate();
    for tb in [&trust_b, &trust_b_off] {
        tb.trust_device(TrustedDeviceRecord {
            device_id: cert_a.device_id,
            user_id: cert_a.user_id,
            device_label: cert_a.device_label.clone(),
            trusted_at_unix: 0,
        })
        .unwrap();
    }

    // 1. Default Slice 3 CoreConfig enables v2 handshake and advertises EXT_CAP_FOLDER_TRANSFER_V1.
    let cfg_b = CoreConfig {
        transport: loopback_cfg(),
        ..CoreConfig::default()
    };
    assert!(cfg_b.enable_protocol_v2);
    assert!(cfg_b.handshake_policy().advertises_folder_transfer());
    let core_b = start_core_with_config(id_b, trust_b, cfg_b).await.unwrap();
    let ticket_b = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep_v2 = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn_v2 = ep_v2.connect_ticket(&ticket_b).await.unwrap();
    let verified_v2 = run_identity_handshake_with_policy(
        &conn_v2,
        ep_v2.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        HandshakePolicy::v2(true),
    )
    .await
    .unwrap();
    assert_eq!(verified_v2.negotiated_version, PROTOCOL_VERSION_V2);
    assert!(verified_v2.supports_folder_transfer());
    assert!(
        verified_v2
            .local_ext_caps
            .contains(EXT_CAP_FOLDER_TRANSFER_V1)
    );
    assert!(
        verified_v2
            .remote_ext_caps
            .contains(EXT_CAP_FOLDER_TRANSFER_V1)
    );

    // 2. Peer opting out of folder transfer (`advertise_folder_transfer = false`) does NOT advertise
    //    it and returns `UnsupportedCapability` on `STREAM_KIND_FOLDER_CONTROL`.
    let cfg_b_off = CoreConfig {
        transport: loopback_cfg(),
        advertise_folder_transfer: false,
        ..CoreConfig::default()
    };
    assert!(!cfg_b_off.handshake_policy().advertises_folder_transfer());
    let core_b_off = start_core_with_config(id_b_off, trust_b_off, cfg_b_off)
        .await
        .unwrap();
    let ticket_b_off =
        ConnectionTicket::decode_string(&core_b_off.snapshot().connection_ticket).unwrap();
    let conn_off = ep_v2.connect_ticket(&ticket_b_off).await.unwrap();
    let verified_off = run_identity_handshake_with_policy(
        &conn_off,
        ep_v2.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        HandshakePolicy::v2(true),
    )
    .await
    .unwrap();
    assert_eq!(verified_off.negotiated_version, PROTOCOL_VERSION_V2);
    assert!(!verified_off.supports_folder_transfer());
    let (mut send, mut recv) = conn_off.open_bi().await.unwrap();
    write_stream_kind(&mut send, STREAM_KIND_FOLDER_CONTROL)
        .await
        .unwrap();
    let reply: FolderMessage = read_cbor_frame(&mut recv, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    match reply {
        FolderMessage::Error(err) => assert_eq!(err.code, ErrorCode::UnsupportedCapability),
        other => panic!("expected UnsupportedCapability FolderError, got {other:?}"),
    }

    // 3. Simulated M1.2 v1-only peer connecting to Core B negotiates v1 cleanly without ExtCapabilitiesV2.
    let ep_v1 = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn_v1 = ep_v1.connect_ticket(&ticket_b).await.unwrap();
    let verified_v1 = run_identity_handshake_with_policy(
        &conn_v1,
        ep_v1.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        HandshakePolicy::v1_only(true),
    )
    .await
    .unwrap();
    assert_eq!(verified_v1.negotiated_version, PROTOCOL_VERSION_V1);
    assert!(!verified_v1.supports_folder_transfer());

    // 4. Untrusted peer opening STREAM_KIND_FOLDER_CONTROL receives NotTrusted before decode.
    let id_untrusted = LocalIdentity::generate("eve").unwrap();
    let ep_u = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn_u = ep_u.connect_ticket(&ticket_b).await.unwrap();
    let _ = run_identity_handshake_with_policy(
        &conn_u,
        ep_u.local_principal(),
        &id_untrusted,
        HandshakeRole::Initiator,
        HandshakePolicy::v2(true),
    )
    .await
    .unwrap();
    let (mut s_u, mut r_u) = conn_u.open_bi().await.unwrap();
    write_stream_kind(&mut s_u, STREAM_KIND_FOLDER_CONTROL)
        .await
        .unwrap();
    let reply_u: FolderMessage = read_cbor_frame(&mut r_u, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    match reply_u {
        FolderMessage::Error(err) => assert_eq!(err.code, ErrorCode::NotTrusted),
        other => panic!("expected NotTrusted FolderError, got {other:?}"),
    }

    ep_u.close().await;
    ep_v1.close().await;
    ep_v2.close().await;
    core_b_off.shutdown().await;
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_v2_handshake_rejects_version_downgrade_without_v1_fallback() {
    let id_a = LocalIdentity::generate("attacker").unwrap();
    let id_b = LocalIdentity::generate("victim").unwrap();
    let trust_b = Arc::new(FileTrustStore::ephemeral());
    let core_b = start_core_with_config(
        id_b,
        trust_b,
        CoreConfig {
            transport: loopback_cfg(),
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let ticket_b = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket_b).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut send, STREAM_KIND_HANDSHAKE)
        .await
        .unwrap();

    let tls_arr: [u8; 32] = conn
        .export_keying_material(b"dropsite-v1-identity-bind", &[])
        .unwrap();
    let my_hello = IdentityHello {
        version: PROTOCOL_VERSION_V1,
        role: HandshakeRole::Initiator,
        supported_versions: vec![PROTOCOL_VERSION_V1, PROTOCOL_VERSION_V2],
        supported_caps: vec![
            Capability::PairingV1,
            Capability::StatusPingV1,
            Capability::SingleFileTransferV1,
        ],
        nonce: [0x55; 32],
        cert: id_a.certificate().clone(),
    };
    write_cbor_frame(&mut send, &my_hello, MAX_HANDSHAKE_FRAME_BYTES)
        .await
        .unwrap();
    let peer_hello: IdentityHello = read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES)
        .await
        .unwrap();
    assert!(peer_hello.supported_versions.contains(&PROTOCOL_VERSION_V2));

    let downgraded_h_id = identity_transcript_hash(
        PROTOCOL_VERSION_V1,
        ep.local_principal().as_bytes(),
        conn.remote_principal().as_bytes(),
        &my_hello,
        &peer_hello,
        &tls_arr,
    )
    .unwrap();
    let bad_proof: IdentityProof =
        sign_identity_proof(&id_a, HandshakeRole::Initiator, &downgraded_h_id);
    write_cbor_frame(&mut send, &bad_proof, MAX_HANDSHAKE_FRAME_BYTES)
        .await
        .unwrap();

    let _peer_proof: Result<IdentityProof, _> =
        read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await;
    let follow_up: Result<ExtCapabilitiesV2, _> =
        read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await;
    assert!(
        follow_up.is_err(),
        "responder must reject downgraded v2 PoP without falling back to v1"
    );

    ep.close().await;
    core_b.shutdown().await;
}
