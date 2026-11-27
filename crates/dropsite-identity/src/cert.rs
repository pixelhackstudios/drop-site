use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{ALG_ED25519, DeviceId, IdentityError, UserId};

pub const CERT_VERSION_V1: u16 = 1;
pub const MAX_DEVICE_LABEL_BYTES: usize = 64;

/// Versioned authorization record issued by a root `UserId` authorizing a per-device `DeviceId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCertificate {
    pub cert_version: u16,
    pub user_id: UserId,
    pub device_id: DeviceId,
    pub device_label: String,
    pub issued_at_unix: u64,
    pub epoch: u64,
    #[serde(with = "serde_bytes")]
    pub user_sig: Vec<u8>,
}

/// Local device key material (root `UserId` secret + device `DeviceId` secret + certificate).
pub struct LocalIdentity {
    user_sk: SigningKey,
    device_sk: SigningKey,
    cert: DeviceCertificate,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct PersistedIdentityBlob {
    pub version: u16,
    #[serde(with = "serde_bytes")]
    pub user_sk_bytes: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub device_sk_bytes: [u8; 32],
    pub cert: DeviceCertificate,
}

impl LocalIdentity {
    /// Generate a fresh root `UserId`, per-device `DeviceId`, and self-signed `DeviceCertificate`.
    pub fn generate(device_label: &str) -> Result<Self, IdentityError> {
        validate_label(device_label)?;
        let user_sk = SigningKey::generate(&mut OsRng);
        let device_sk = SigningKey::generate(&mut OsRng);
        let user_id = UserId::from_ed25519_bytes(user_sk.verifying_key().to_bytes());
        let device_id = DeviceId::from_ed25519_bytes(device_sk.verifying_key().to_bytes());
        let issued_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let payload = cert_signing_bytes(
            CERT_VERSION_V1,
            &user_id,
            &device_id,
            device_label,
            issued_at_unix,
            1,
        )?;
        let sig = user_sk.sign(&payload);
        let cert = DeviceCertificate {
            cert_version: CERT_VERSION_V1,
            user_id,
            device_id,
            device_label: device_label.to_owned(),
            issued_at_unix,
            epoch: 1,
            user_sig: sig.to_bytes().to_vec(),
        };
        verify_certificate(&cert)?;
        Ok(Self {
            user_sk,
            device_sk,
            cert,
        })
    }

    pub fn user_id(&self) -> UserId {
        self.cert.user_id
    }

    pub fn device_id(&self) -> DeviceId {
        self.cert.device_id
    }

    pub fn certificate(&self) -> &DeviceCertificate {
        &self.cert
    }

    /// Sign protocol proof-of-possession bytes with this device's private key.
    pub fn sign_device_message(&self, msg: &[u8]) -> [u8; 64] {
        self.device_sk.sign(msg).to_bytes()
    }

    pub(crate) fn to_persisted_blob(&self) -> PersistedIdentityBlob {
        PersistedIdentityBlob {
            version: 1,
            user_sk_bytes: self.user_sk.to_bytes(),
            device_sk_bytes: self.device_sk.to_bytes(),
            cert: self.cert.clone(),
        }
    }

    pub(crate) fn from_persisted_blob(blob: PersistedIdentityBlob) -> Result<Self, IdentityError> {
        if blob.version != 1 {
            return Err(IdentityError::SecretStore(format!(
                "unsupported keystore blob version {}",
                blob.version
            )));
        }
        verify_certificate(&blob.cert)?;
        let user_bytes = Zeroizing::new(blob.user_sk_bytes);
        let device_bytes = Zeroizing::new(blob.device_sk_bytes);
        let user_sk = SigningKey::from_bytes(&user_bytes);
        let device_sk = SigningKey::from_bytes(&device_bytes);
        if user_sk.verifying_key().to_bytes() != blob.cert.user_id.key {
            return Err(IdentityError::InvalidKey(
                "persisted user key does not match certificate".into(),
            ));
        }
        if device_sk.verifying_key().to_bytes() != blob.cert.device_id.key {
            return Err(IdentityError::InvalidKey(
                "persisted device key does not match certificate".into(),
            ));
        }
        Ok(Self {
            user_sk,
            device_sk,
            cert: blob.cert,
        })
    }
}

fn validate_label(label: &str) -> Result<(), IdentityError> {
    let trimmed = label.trim();
    if trimmed.is_empty() || label.len() > MAX_DEVICE_LABEL_BYTES {
        return Err(IdentityError::InvalidLabel(format!(
            "label must be 1..={MAX_DEVICE_LABEL_BYTES} bytes"
        )));
    }
    if label.chars().any(|c| c.is_control()) {
        return Err(IdentityError::InvalidLabel(
            "control characters forbidden in device label".into(),
        ));
    }
    Ok(())
}

fn cert_signing_bytes(
    ver: u16,
    user_id: &UserId,
    device_id: &DeviceId,
    label: &str,
    issued_at_unix: u64,
    epoch: u64,
) -> Result<Vec<u8>, IdentityError> {
    let mut out = b"dropsite-v1-device-cert".to_vec();
    let tuple = (ver, user_id, device_id, label, issued_at_unix, epoch);
    ciborium::into_writer(&tuple, &mut out)
        .map_err(|e| IdentityError::Serialization(e.to_string()))?;
    Ok(out)
}

/// Strictly verify a `DeviceCertificate` and return the certified Ed25519 device verifying key.
pub fn verify_certificate(cert: &DeviceCertificate) -> Result<VerifyingKey, IdentityError> {
    if cert.cert_version != CERT_VERSION_V1 {
        return Err(IdentityError::UnsupportedCertVersion(cert.cert_version));
    }
    if cert.user_id.alg != ALG_ED25519 || cert.device_id.alg != ALG_ED25519 {
        return Err(IdentityError::InvalidKey(
            "unsupported key algorithm tag".into(),
        ));
    }
    validate_label(&cert.device_label)?;

    let user_vk = VerifyingKey::from_bytes(&cert.user_id.key)
        .map_err(|e| IdentityError::InvalidKey(e.to_string()))?;
    let device_vk = VerifyingKey::from_bytes(&cert.device_id.key)
        .map_err(|e| IdentityError::InvalidKey(e.to_string()))?;
    let sig_arr: [u8; 64] = cert
        .user_sig
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::InvalidSignature("expected 64-byte Ed25519 signature".into()))?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = cert_signing_bytes(
        cert.cert_version,
        &cert.user_id,
        &cert.device_id,
        &cert.device_label,
        cert.issued_at_unix,
        cert.epoch,
    )?;
    user_vk
        .verify(&payload, &sig)
        .map_err(|e| IdentityError::InvalidSignature(e.to_string()))?;
    Ok(device_vk)
}
