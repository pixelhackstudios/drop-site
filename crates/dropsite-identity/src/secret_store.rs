use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cert::PersistedIdentityBlob;
use crate::{IdentityError, LocalIdentity, SecretBytes};

/// Persistence boundary for local device secret keys (`INV-SEC-05`).
/// Implementations must NEVER silently fall back to unencrypted plaintext files.
pub trait SecretStore: Send + Sync {
    fn load_identity(&self) -> Result<Option<LocalIdentity>, IdentityError>;
    fn save_identity(&self, identity: &LocalIdentity) -> Result<(), IdentityError>;
}

/// Explicit non-persistent in-memory secret store for `--ephemeral` CLI and automated CI tests.
#[derive(Default)]
pub struct EphemeralSecretStore {
    inner: Mutex<Option<PersistedIdentityBlob>>,
}

impl EphemeralSecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for EphemeralSecretStore {
    fn load_identity(&self) -> Result<Option<LocalIdentity>, IdentityError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| IdentityError::SecretStore("ephemeral lock poisoned".into()))?;
        match &*guard {
            Some(blob) => {
                let bytes = encode_blob(blob)?;
                let decoded: PersistedIdentityBlob = ciborium::from_reader(bytes.as_slice())
                    .map_err(|e| IdentityError::Serialization(e.to_string()))?;
                Ok(Some(LocalIdentity::from_persisted_blob(decoded)?))
            }
            None => Ok(None),
        }
    }

    fn save_identity(&self, identity: &LocalIdentity) -> Result<(), IdentityError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| IdentityError::SecretStore("ephemeral lock poisoned".into()))?;
        *guard = Some(identity.to_persisted_blob());
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct EncryptedKeystoreFile {
    version: u16,
    #[serde(with = "serde_bytes")]
    salt: [u8; 16],
    #[serde(with = "serde_bytes")]
    nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
}

/// Passphrase-encrypted local keystore (Argon2id + AES-256-GCM) with atomic durable writes
/// and 0600 file permissions on Unix. Refuses empty passphrases; never writes plaintext keys.
pub struct EncryptedFileSecretStore {
    path: PathBuf,
    passphrase: SecretBytes,
}

impl EncryptedFileSecretStore {
    pub fn new(path: impl Into<PathBuf>, passphrase: SecretBytes) -> Result<Self, IdentityError> {
        if passphrase.as_bytes().is_empty() {
            return Err(IdentityError::SecretStore(
                "passphrase must not be empty (plaintext key storage forbidden)".into(),
            ));
        }
        Ok(Self {
            path: path.into(),
            passphrase,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl SecretStore for EncryptedFileSecretStore {
    fn load_identity(&self) -> Result<Option<LocalIdentity>, IdentityError> {
        if !self.path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read(&self.path)
            .map_err(|e| IdentityError::SecretStore(format!("read keystore: {e}")))?;
        let env: EncryptedKeystoreFile = ciborium::from_reader(raw.as_slice())
            .map_err(|e| IdentityError::SecretStore(format!("parse keystore: {e}")))?;
        if env.version != 1 {
            return Err(IdentityError::SecretStore(format!(
                "unsupported encrypted keystore version {}",
                env.version
            )));
        }
        let key = derive_key(self.passphrase.as_bytes(), &env.salt)?;
        let cipher = Aes256Gcm::new_from_slice(&*key)
            .map_err(|e| IdentityError::SecretStore(e.to_string()))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&env.nonce), env.ciphertext.as_ref())
                .map_err(|_| {
                    IdentityError::SecretStore(
                        "failed to decrypt keystore (wrong passphrase or corrupted file)".into(),
                    )
                })?,
        );
        let blob: PersistedIdentityBlob = ciborium::from_reader(plaintext.as_slice())
            .map_err(|e| IdentityError::Serialization(e.to_string()))?;
        Ok(Some(LocalIdentity::from_persisted_blob(blob)?))
    }

    fn save_identity(&self, identity: &LocalIdentity) -> Result<(), IdentityError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| IdentityError::SecretStore(format!("create keystore dir: {e}")))?;
        }
        let plaintext = Zeroizing::new(encode_blob(&identity.to_persisted_blob())?);
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);

        let key = derive_key(self.passphrase.as_bytes(), &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&*key)
            .map_err(|e| IdentityError::SecretStore(e.to_string()))?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
            .map_err(|e| IdentityError::SecretStore(format!("encrypt keystore: {e}")))?;

        let env = EncryptedKeystoreFile {
            version: 1,
            salt,
            nonce,
            ciphertext,
        };
        let mut encoded = Vec::new();
        ciborium::into_writer(&env, &mut encoded)
            .map_err(|e| IdentityError::Serialization(e.to_string()))?;

        let tmp = self.path.with_extension("keystore.tmp");
        {
            let mut f = create_restricted_file(&tmp)?;
            f.write_all(&encoded)
                .map_err(|e| IdentityError::SecretStore(format!("write keystore: {e}")))?;
            f.sync_all()
                .map_err(|e| IdentityError::SecretStore(format!("sync keystore: {e}")))?;
        }
        std::fs::rename(&tmp, &self.path)
            .map_err(|e| IdentityError::SecretStore(format!("replace keystore: {e}")))?;
        sync_parent_dir(&self.path);
        Ok(())
    }
}

fn encode_blob(blob: &PersistedIdentityBlob) -> Result<Vec<u8>, IdentityError> {
    let mut out = Vec::new();
    ciborium::into_writer(blob, &mut out)
        .map_err(|e| IdentityError::Serialization(e.to_string()))?;
    Ok(out)
}

fn derive_key(passphrase: &[u8], salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|e| IdentityError::SecretStore(format!("argon2id kdf failed: {e}")))?;
    Ok(out)
}

fn create_restricted_file(path: &Path) -> Result<std::fs::File, IdentityError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| IdentityError::SecretStore(format!("create temp keystore: {e}")))
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}
