#![forbid(unsafe_code)]

//! DropSite cryptographic identity, device certificates, secret storage, and device-specific trust.
//!
//! `UserId` proves control of a cryptographic root key, NOT real-world human identity.

pub mod cert;
pub mod secret_store;
pub mod trust_store;
mod trust_sync;

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use cert::{DeviceCertificate, LocalIdentity, verify_certificate};
pub use secret_store::{EncryptedFileSecretStore, EphemeralSecretStore, SecretStore};
pub use trust_store::{
    FileTrustStore, TrustGeneration, TrustPersistenceFaults, TrustStore, TrustedDeviceRecord,
};

/// Algorithm tag for Ed25519 keys (allows future algorithm agility without wire breakage).
pub const ALG_ED25519: u8 = 1;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid key length or encoding: {0}")]
    InvalidKey(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("unsupported certificate version: {0}")]
    UnsupportedCertVersion(u16),
    #[error("invalid device label: {0}")]
    InvalidLabel(String),
    #[error("secret store error: {0}")]
    SecretStore(String),
    #[error("trust store error: {0}")]
    TrustStore(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Portable cryptographic root identity (`Ed25519` public key).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UserId {
    pub alg: u8,
    #[serde(with = "serde_bytes")]
    pub key: [u8; 32],
}

impl UserId {
    pub fn from_ed25519_bytes(key: [u8; 32]) -> Self {
        Self {
            alg: ALG_ED25519,
            key,
        }
    }

    pub fn short_hex(&self) -> String {
        hex::encode(&self.key[..6])
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.key)
    }

    pub fn from_hex(s: &str) -> Result<Self, IdentityError> {
        let bytes = hex::decode(s).map_err(|e| IdentityError::InvalidKey(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| IdentityError::InvalidKey("expected 32-byte Ed25519 key".into()))?;
        Ok(Self::from_ed25519_bytes(arr))
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserId(ed25519:{})", self.short_hex())
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

/// Per-device cryptographic identity (`Ed25519` public key).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceId {
    pub alg: u8,
    #[serde(with = "serde_bytes")]
    pub key: [u8; 32],
}

impl DeviceId {
    pub fn from_ed25519_bytes(key: [u8; 32]) -> Self {
        Self {
            alg: ALG_ED25519,
            key,
        }
    }

    pub fn short_hex(&self) -> String {
        hex::encode(&self.key[..6])
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.key)
    }

    pub fn from_hex(s: &str) -> Result<Self, IdentityError> {
        let bytes = hex::decode(s).map_err(|e| IdentityError::InvalidKey(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| IdentityError::InvalidKey("expected 32-byte Ed25519 key".into()))?;
        Ok(Self::from_ed25519_bytes(arr))
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId(ed25519:{})", self.short_hex())
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

/// Zeroizing secret buffer with guaranteed redacted `Debug` output (`INV-OBS-01`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.0.len())
    }
}
