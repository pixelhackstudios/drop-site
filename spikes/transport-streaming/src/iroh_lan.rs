use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use iroh::{
    Endpoint, EndpointAddr, RelayMode,
    endpoint::{Connection, PortmapperConfig, presets},
};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::{ConnectionTicket, SecretBytes, decode_cbor_bounded, encode_cbor_bounded};

pub const DROPSITE_ALPN: &[u8] = b"/dropsite/1";
const MAX_HANDSHAKE_FRAME: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCertificate {
    pub cert_version: u16,
    pub user_pubkey: [u8; 32],
    pub device_pubkey: [u8; 32],
    pub device_label: String,
    pub user_sig: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum HandshakeRole {
    Initiator,
    Responder,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityHello {
    pub role: HandshakeRole,
    pub supported_versions: Vec<u16>,
    pub nonce: [u8; 32],
    pub cert: DeviceCertificate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityProof {
    pub role: HandshakeRole,
    pub device_sig: Vec<u8>,
}

pub struct LocalDeviceIdentity {
    pub user_sk: SigningKey,
    pub device_sk: SigningKey,
    pub cert: DeviceCertificate,
}

impl LocalDeviceIdentity {
    pub fn generate(label: &str) -> Result<Self> {
        let user_sk = SigningKey::generate(&mut OsRng);
        let device_sk = SigningKey::generate(&mut OsRng);
        let user_pk = user_sk.verifying_key().to_bytes();
        let device_pk = device_sk.verifying_key().to_bytes();

        let payload = cert_signing_bytes(1, &user_pk, &device_pk, label)?;
        let sig = user_sk.sign(&payload);
        let cert = DeviceCertificate {
            cert_version: 1,
            user_pubkey: user_pk,
            device_pubkey: device_pk,
            device_label: label.to_owned(),
            user_sig: sig.to_bytes().to_vec(),
        };
        Ok(Self {
            user_sk,
            device_sk,
            cert,
        })
    }
}

fn cert_signing_bytes(
    ver: u16,
    user_pk: &[u8; 32],
    device_pk: &[u8; 32],
    label: &str,
) -> Result<Vec<u8>> {
    let mut out = b"dropsite-v1-device-cert".to_vec();
    out.extend_from_slice(&encode_cbor_bounded(&(ver, user_pk, device_pk, label), 4096)?);
    Ok(out)
}

pub fn verify_cert(cert: &DeviceCertificate) -> Result<VerifyingKey> {
    let user_vk = VerifyingKey::from_bytes(&cert.user_pubkey).context("invalid user pubkey")?;
    let device_vk =
        VerifyingKey::from_bytes(&cert.device_pubkey).context("invalid device pubkey")?;
    let sig_arr: [u8; 64] = cert
        .user_sig
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid user signature length"))?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = cert_signing_bytes(
        cert.cert_version,
        &cert.user_pubkey,
        &cert.device_pubkey,
        &cert.device_label,
    )?;
    user_vk
        .verify(&payload, &sig)
        .context("DeviceCertificate signature invalid")?;
    Ok(device_vk)
}

/// Bind a strictly LAN-only Iroh 1.5 endpoint:
/// - `presets::Minimal` (sets TLS crypto provider only; no relays, no Pkarr/DNS lookup)
/// - `RelayMode::Disabled` (explicit)
/// - `PortmapperConfig::Disabled` (prevents UPnP/SSDP multicast probes!)
/// - Optional local mDNS lookup only.
pub async fn bind_lan_only_endpoint(enable_mdns: bool, alpns: Vec<Vec<u8>>) -> Result<Endpoint> {
    let endpoint = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .alpns(alpns)
        .bind()
        .await
        .context("bind LAN-only iroh endpoint")?;

    if enable_mdns {
        let mdns = MdnsAddressLookup::builder()
            .build(endpoint.id())
            .context("build MdnsAddressLookup")?;
        endpoint
            .address_lookup()
            .context("endpoint missing address lookup")?
            .add(mdns);
    }
    Ok(endpoint)
}

pub fn make_connection_ticket(ep: &Endpoint) -> Result<ConnectionTicket> {
    let addr = ep.addr();
    let direct_addrs = addr.ip_addrs().copied().collect();
    Ok(ConnectionTicket {
        version: 1,
        endpoint_id_hex: ep.id().to_string(),
        direct_addrs,
    })
}

pub fn endpoint_addr_from_ticket(ticket: &ConnectionTicket) -> Result<EndpointAddr> {
    let id: iroh::EndpointId = ticket.endpoint_id_hex.parse().context("parse EndpointId")?;
    Ok(EndpointAddr::from_parts(
        id,
        ticket
            .direct_addrs
            .iter()
            .copied()
            .map(iroh::TransportAddr::Ip),
    ))
}

/// Run the session-bound cryptographic proof-of-possession handshake over a QUIC bi-stream.
/// Returns `(verified_remote_device_pubkey, sas_6digit_code)` bound to TLS `export_keying_material`.
pub async fn run_identity_handshake(
    conn: &Connection,
    local_transport_id: iroh::EndpointId,
    local: &LocalDeviceIdentity,
    role: HandshakeRole,
    presented_cert_override: Option<DeviceCertificate>,
) -> Result<([u8; 32], u32)> {
    let (mut send, mut recv) = match role {
        HandshakeRole::Initiator => conn.open_bi().await.context("open handshake bi")?,
        HandshakeRole::Responder => conn.accept_bi().await.context("accept handshake bi")?,
    };

    let mut tls_exporter = [0u8; 32];
    conn.export_keying_material(&mut tls_exporter, b"dropsite-v1-identity-bind", &[])
        .map_err(|e| anyhow::anyhow!("export_keying_material failed: {e:?}"))?;
    let tls_secret = SecretBytes::new(tls_exporter.to_vec());

    let mut nonce = [0u8; 32];
    rand::RngCore::fill_bytes(&mut OsRng, &mut nonce);
    let my_hello = IdentityHello {
        role,
        supported_versions: vec![1],
        nonce,
        cert: presented_cert_override.unwrap_or_else(|| local.cert.clone()),
    };

    let peer_hello: IdentityHello = match role {
        HandshakeRole::Initiator => {
            write_frame(&mut send, &my_hello).await?;
            read_frame(&mut recv).await?
        }
        HandshakeRole::Responder => {
            let ph: IdentityHello = read_frame(&mut recv).await?;
            write_frame(&mut send, &my_hello).await?;
            ph
        }
    };

    if peer_hello.role == role {
        bail!("role collision in IdentityHello");
    }
    let remote_vk = verify_cert(&peer_hello.cert)?;

    let remote_tp = conn.remote_id();
    let (init_hello, resp_hello, init_tp, resp_tp) = match role {
        HandshakeRole::Initiator => (
            &my_hello,
            &peer_hello,
            local_transport_id.as_bytes().as_slice(),
            remote_tp.as_bytes().as_slice(),
        ),
        HandshakeRole::Responder => (
            &peer_hello,
            &my_hello,
            remote_tp.as_bytes().as_slice(),
            local_transport_id.as_bytes().as_slice(),
        ),
    };

    let transcript_bytes = encode_cbor_bounded(
        &(
            DROPSITE_ALPN,
            1u16,
            init_tp,
            resp_tp,
            init_hello,
            resp_hello,
            tls_secret.as_bytes(),
        ),
        MAX_HANDSHAKE_FRAME * 2,
    )?;
    let h_id = blake3::derive_key("dropsite-v1-id-transcript", &transcript_bytes);

    let mut sig_msg = b"dropsite-v1-device-pop".to_vec();
    sig_msg.push(role as u8);
    sig_msg.extend_from_slice(&h_id);
    let my_proof = IdentityProof {
        role,
        device_sig: local.device_sk.sign(&sig_msg).to_bytes().to_vec(),
    };

    let peer_proof: IdentityProof = match role {
        HandshakeRole::Initiator => {
            write_frame(&mut send, &my_proof).await?;
            read_frame(&mut recv).await?
        }
        HandshakeRole::Responder => {
            let pp: IdentityProof = read_frame(&mut recv).await?;
            write_frame(&mut send, &my_proof).await?;
            pp
        }
    };

    let mut peer_sig_msg = b"dropsite-v1-device-pop".to_vec();
    peer_sig_msg.push(peer_hello.role as u8);
    peer_sig_msg.extend_from_slice(&h_id);
    let sig_arr: [u8; 64] = peer_proof
        .device_sig
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid peer proof signature len"))?;
    remote_vk
        .verify(&peer_sig_msg, &Signature::from_bytes(&sig_arr))
        .context("peer failed DeviceId proof-of-possession!")?;

    // Derive session-bound SAS (demonstrating TLS exporter binding; formal commitment review in ADR-0002).
    let mut sas_mat = [0u8; 32];
    conn.export_keying_material(&mut sas_mat, b"dropsite-v1-pairing-sas", &h_id)
        .map_err(|e| anyhow::anyhow!("sas export failed: {e:?}"))?;
    let sas_num = u32::from_be_bytes([sas_mat[0], sas_mat[1], sas_mat[2], sas_mat[3]]) % 1_000_000;
    let _ = send.finish();
    Ok((peer_hello.cert.device_pubkey, sas_num))
}

async fn write_frame<T: Serialize>(send: &mut iroh::endpoint::SendStream, val: &T) -> Result<()> {
    let bytes = encode_cbor_bounded(val, MAX_HANDSHAKE_FRAME)?;
    let len = (bytes.len() as u32).to_be_bytes();
    send.write_all(&len).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

async fn read_frame<T: for<'de> Deserialize<'de>>(
    recv: &mut iroh::endpoint::RecvStream,
) -> Result<T> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_HANDSHAKE_FRAME {
        bail!("handshake frame exceeds limit: {len}");
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    decode_cbor_bounded(&buf, MAX_HANDSHAKE_FRAME)
}
