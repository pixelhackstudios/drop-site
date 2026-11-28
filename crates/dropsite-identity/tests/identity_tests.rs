use dropsite_identity::{
    DeviceId, EncryptedFileSecretStore, FileTrustStore, LocalIdentity, SecretBytes, SecretStore,
    TrustStore, TrustedDeviceRecord, verify_certificate,
};

#[test]
fn test_secret_bytes_redacted_in_debug() {
    let secret = SecretBytes::new(vec![0xDE, 0xAD, 0xBE, 0xEF]);
    let rendered = format!("{secret:?}");
    assert!(rendered.contains("REDACTED"));
    assert!(!rendered.contains("222"));
    assert!(!rendered.contains("DE"));
}

#[test]
fn test_certificate_verification_and_tamper_rejection() {
    let id = LocalIdentity::generate("workstation-a").expect("generate identity");
    assert!(verify_certificate(id.certificate()).is_ok());

    let mut tampered_label = id.certificate().clone();
    tampered_label.device_label = "evil-imposter".into();
    assert!(verify_certificate(&tampered_label).is_err());

    let mut tampered_device = id.certificate().clone();
    tampered_device.device_id.key[0] ^= 0xFF;
    assert!(verify_certificate(&tampered_device).is_err());

    assert!(LocalIdentity::generate("").is_err());
    assert!(LocalIdentity::generate("bad\nlabel").is_err());
}

#[test]
fn test_encrypted_secret_store_roundtrip_and_security() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ks_path = tmp.path().join("identity.keystore");

    // Empty passphrase must be rejected (no plaintext fallback).
    assert!(EncryptedFileSecretStore::new(&ks_path, SecretBytes::new(vec![])).is_err());

    let store = EncryptedFileSecretStore::new(&ks_path, SecretBytes::new(b"s3cr3t-pass!".to_vec()))
        .expect("create store");
    assert!(store.load_identity().expect("load empty").is_none());

    let original = LocalIdentity::generate("desktop-main").expect("gen");
    store.save_identity(&original).expect("save");

    // Raw ciphertext on disk must not contain plaintext device label or raw public/private keys.
    let raw_disk = std::fs::read(&ks_path).expect("read raw file");
    assert!(
        !raw_disk
            .windows(b"desktop-main".len())
            .any(|w| w == b"desktop-main"),
        "plaintext label leaked in encrypted keystore file"
    );

    // Reload with correct passphrase yields identical UserId & DeviceId.
    let reloaded = store
        .load_identity()
        .expect("load")
        .expect("identity present");
    assert_eq!(reloaded.user_id(), original.user_id());
    assert_eq!(reloaded.device_id(), original.device_id());
    assert_eq!(reloaded.certificate(), original.certificate());

    // Wrong passphrase fails decryption.
    let wrong = EncryptedFileSecretStore::new(&ks_path, SecretBytes::new(b"wrong-pass".to_vec()))
        .expect("wrong store");
    assert!(wrong.load_identity().is_err());
}

#[test]
fn test_trust_store_device_specific_persistence_and_revocation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("trust.cbor");
    let id_a = LocalIdentity::generate("laptop-1").expect("gen a");
    let other_device_same_user = DeviceId::from_ed25519_bytes([0x55; 32]);

    {
        let store = FileTrustStore::open(&path).expect("open");
        assert!(!store.is_trusted(&id_a.device_id()).expect("check"));
        store
            .trust_device(TrustedDeviceRecord {
                device_id: id_a.device_id(),
                user_id: id_a.user_id(),
                device_label: "laptop-1".into(),
                trusted_at_unix: 1_700_000_000,
            })
            .expect("trust");
        assert!(store.is_trusted(&id_a.device_id()).expect("trusted"));
        // INV-SEC-04: another DeviceId claiming same UserId is NOT automatically trusted.
        assert!(
            !store
                .is_trusted(&other_device_same_user)
                .expect("untrusted")
        );
    }

    // Reopen from disk and verify persistence + revocation.
    let reopened = FileTrustStore::open(&path).expect("reopen");
    assert!(
        reopened
            .is_trusted(&id_a.device_id())
            .expect("still trusted")
    );
    assert!(reopened.revoke_device(&id_a.device_id()).expect("revoke"));
    assert!(!reopened.is_trusted(&id_a.device_id()).expect("revoked"));
}

#[test]
#[cfg(target_os = "linux")]
fn trust_generation_survives_reopen_and_changes_after_repairing() {
    #[derive(serde::Serialize)]
    struct LegacyTrustFile {
        version: u16,
        devices: Vec<TrustedDeviceRecord>,
    }

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("trust.cbor");
    let identity = LocalIdentity::generate("peer").unwrap();
    let id = identity.device_id();
    let record = TrustedDeviceRecord {
        device_id: id,
        user_id: identity.user_id(),
        device_label: "peer".into(),
        trusted_at_unix: 1_700_000_000,
    };
    ciborium::into_writer(
        &LegacyTrustFile {
            version: 1,
            devices: vec![record.clone()],
        },
        std::fs::File::create(&path).unwrap(),
    )
    .unwrap();

    let original = FileTrustStore::open(&path)
        .unwrap()
        .trust_generation(&id)
        .unwrap()
        .unwrap();
    let reopened = FileTrustStore::open(&path).unwrap();
    assert_eq!(reopened.trust_generation(&id).unwrap(), Some(original));
    reopened.trust_device(record.clone()).unwrap();
    assert_eq!(reopened.trust_generation(&id).unwrap(), Some(original));
    assert!(reopened.revoke_device(&id).unwrap());
    drop(reopened);

    let reopened = FileTrustStore::open(&path).unwrap();
    assert_eq!(reopened.trust_generation(&id).unwrap(), None);
    reopened.trust_device(record).unwrap();
    let renewed = reopened.trust_generation(&id).unwrap().unwrap();
    assert_ne!(renewed, original);
    drop(reopened);
    assert_eq!(
        FileTrustStore::open(&path)
            .unwrap()
            .trust_generation(&id)
            .unwrap(),
        Some(renewed)
    );
}

fn trusted_record(label: &str) -> TrustedDeviceRecord {
    let identity = LocalIdentity::generate(label).unwrap();
    TrustedDeviceRecord {
        device_id: identity.device_id(),
        user_id: identity.user_id(),
        device_label: label.into(),
        trusted_at_unix: 1,
    }
}

#[test]
fn independently_opened_trust_stores_observe_revocations_and_merge_writes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("trust.cbor");
    let listener = FileTrustStore::open(&path).unwrap();
    let revoked = trusted_record("revoked");
    let other = trusted_record("other");
    listener.trust_device(revoked.clone()).unwrap();
    let cli = FileTrustStore::open(&path).unwrap();
    assert!(cli.revoke_device(&revoked.device_id).unwrap());
    assert!(!listener.is_trusted(&revoked.device_id).unwrap());
    cli.trust_device(other.clone()).unwrap();
    assert!(listener.is_trusted(&other.device_id).unwrap());
    listener.trust_device(trusted_record("third")).unwrap();
    assert!(cli.is_trusted(&other.device_id).unwrap());
    assert!(!cli.is_trusted(&revoked.device_id).unwrap());
}

#[test]
fn failed_trust_replacement_leaves_revocation_pending_and_retryable() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("trust.cbor");
    let store = FileTrustStore::open(&path).unwrap();
    let peer = trusted_record("peer");
    store.trust_device(peer.clone()).unwrap();
    let obstruction = path.with_extension("trust.tmp");
    std::fs::create_dir(&obstruction).unwrap();
    assert!(store.revoke_device(&peer.device_id).is_err());
    assert!(!store.is_trusted(&peer.device_id).unwrap());
    assert!(
        !FileTrustStore::open(&path)
            .unwrap()
            .is_trusted(&peer.device_id)
            .unwrap()
    );
    std::fs::remove_dir(obstruction).unwrap();
    assert!(store.revoke_device(&peer.device_id).unwrap());
    assert!(
        !FileTrustStore::open(&path)
            .unwrap()
            .is_trusted(&peer.device_id)
            .unwrap()
    );
}

#[test]
fn failed_journal_write_denies_trust_for_other_instances_in_the_process() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("trust.cbor");
    let store = FileTrustStore::open(&path).unwrap();
    let peer = trusted_record("peer");
    store.trust_device(peer.clone()).unwrap();
    let obstruction = path.with_extension("trust.revocations.tmp");
    std::fs::create_dir(&obstruction).unwrap();
    assert!(store.revoke_device(&peer.device_id).is_err());
    drop(store);

    let reopened = FileTrustStore::open(&path).unwrap();
    assert!(!reopened.is_trusted(&peer.device_id).unwrap());
    std::fs::remove_dir(obstruction).unwrap();
    assert!(reopened.revoke_device(&peer.device_id).unwrap());
}

/// `commit_if_trusted` holds the profile lock across `commit`, so a revocation
/// through another store instance (another process) is ordered after it, and
/// the obsolete grant authorizes nothing afterwards (P1-14).
#[test]
fn commit_if_trusted_is_ordered_with_revocation_and_repairing_by_other_instances() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("trust.cbor");
    let record = trusted_record("peer");
    let id = record.device_id;
    let ours = Arc::new(FileTrustStore::open(&path).unwrap());
    let other_process = FileTrustStore::open(&path).unwrap();
    ours.trust_device(record.clone()).unwrap();
    let granted = ours.trust_generation(&id).unwrap().unwrap();

    let committed = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn({
        let ours = ours.clone();
        let committed = committed.clone();
        move || {
            ours.commit_if_trusted(&id, Some(granted), &mut || {
                entered_tx.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
                committed.store(true, Ordering::SeqCst);
            })
            .unwrap()
        }
    });
    entered_rx.recv().unwrap();
    assert!(other_process.revoke_device(&id).unwrap());
    assert!(
        committed.load(Ordering::SeqCst),
        "revocation completed while a commit it would have denied was running"
    );
    assert!(worker.join().unwrap());

    let mut ran = false;
    assert!(
        !ours
            .commit_if_trusted(&id, None, &mut || ran = true)
            .unwrap()
    );
    assert!(
        !ours
            .commit_if_trusted(&id, Some(granted), &mut || ran = true)
            .unwrap()
    );
    other_process.trust_device(record).unwrap();
    assert!(
        !ours
            .commit_if_trusted(&id, Some(granted), &mut || ran = true)
            .unwrap(),
        "a re-paired device must not satisfy the obsolete generation"
    );
    assert!(!ran);
    assert!(
        ours.commit_if_trusted(&id, None, &mut || ran = true)
            .unwrap()
    );
    assert!(ran);
}
