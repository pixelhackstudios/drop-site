use std::fs;
use std::sync::atomic::AtomicBool;

use dropsite_identity::DeviceId;
use dropsite_transfers::{
    ConfinedReceiveRoot, DurabilityLevel, FOLDER_RESUME_RECORD_NAME, FinalizeFaultHooks,
    RecoveryOutcome, ResourceBudgetManager, STAGING_DIR_NAME, TransferBudgetConfig,
    finalize_folder_durable_with_hooks, folder_resume_staging_key,
    recover_all_staging_for_receiver, recover_staging_for_receiver,
};

use super::transfers_folder_recovery_tests::stage_verified_folder;
use super::transfers_folder_resume_payload_tests::exercise_interrupted_payload;

#[test]
fn folder_resume_recovery_classifies_live_retained_foreign_and_incomplete_stages() {
    let recv = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(recv.path()).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let owner = DeviceId::from_ed25519_bytes([1; 32]);
    let other = DeviceId::from_ed25519_bytes([2; 32]);
    let key = folder_resume_staging_key(owner, "11111111111111111111111111111111").unwrap();
    let stage_path = recv.path().join(STAGING_DIR_NAME).join(&key);
    let recover = |receiver| recover_staging_for_receiver(&root, &key, &budgets, receiver).unwrap();

    // Recovery before the stage lock exists cannot create it for a different profile.
    fs::create_dir(&stage_path).unwrap();
    assert_eq!(recover(other), RecoveryOutcome::PreservedForeignResume);
    assert_eq!(fs::read_dir(&stage_path).unwrap().count(), 0);
    fs::remove_dir(&stage_path).unwrap();

    let stage = || {
        root.create_staged_folder_transfer(
            &key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap()
    };
    let live = stage();
    assert_eq!(recover(owner), RecoveryOutcome::SkippedLiveTransfer);
    fs::write(stage_path.join("folder-resume.tmp"), b"interrupted write").unwrap();
    drop(live);
    assert_eq!(recover(other), RecoveryOutcome::PreservedForeignResume);
    assert_eq!(recover(owner), RecoveryOutcome::CleanedUnjournaledStaging);
    assert!(!stage_path.exists());

    drop(stage());
    let marker = stage_path.join(FOLDER_RESUME_RECORD_NAME);
    fs::write(
        &marker,
        b"record presence is classified before Core validation",
    )
    .unwrap();
    assert_eq!(
        recover_all_staging_for_receiver(&root, &budgets, owner)
            .unwrap()
            .outcomes,
        vec![(key.clone(), RecoveryOutcome::RetainedFolderResume)]
    );
    assert_eq!(recover(other), RecoveryOutcome::PreservedForeignResume);
    assert!(marker.exists());
}

#[test]
fn folder_resume_finalization_journal_takes_precedence_for_its_owner() {
    let recv = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(recv.path()).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let owner = DeviceId::from_ed25519_bytes([3; 32]);
    let other = DeviceId::from_ed25519_bytes([4; 32]);
    let key = folder_resume_staging_key(owner, "22222222222222222222222222222222").unwrap();
    let (stage, manifest, tree_root, file_roots) = stage_verified_folder(
        &root,
        &budgets,
        &key,
        "published",
        &[("sub/file", b"bytes")],
    );
    let stage_path = recv.path().join(STAGING_DIR_NAME).join(&key);
    fs::write(stage_path.join(FOLDER_RESUME_RECORD_NAME), b"resume marker").unwrap();
    assert!(
        finalize_folder_durable_with_hooks(
            &root,
            stage,
            &manifest,
            tree_root,
            &file_roots,
            DurabilityLevel::FullDirectoryAndFileSync,
            &budgets,
            &AtomicBool::new(false),
            FinalizeFaultHooks {
                simulate_crash_after_rename: true,
                ..Default::default()
            },
            |_| {},
        )
        .is_ok()
    );
    assert_eq!(
        recover_staging_for_receiver(&root, &key, &budgets, other).unwrap(),
        RecoveryOutcome::PreservedForeignResume
    );
    assert!(stage_path.join("finalize.cbor").exists());
    assert!(matches!(
        recover_staging_for_receiver(&root, &key, &budgets, owner).unwrap(),
        RecoveryOutcome::RecoveredCompleted { .. }
            | RecoveryOutcome::RecoveredIdentityUncertain { .. }
    ));
    assert_eq!(
        fs::read(recv.path().join("published/sub/file")).unwrap(),
        b"bytes"
    );
    assert!(!stage_path.exists());
}

#[tokio::test]
async fn folder_resume_commit_marker_requires_the_complete_catalog_and_reclaims_exclusively() {
    use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
    use dropsite_protocol::folder_resume::{
        FolderResumeCatalogChunk, FolderResumeCommitment, FolderResumeId,
    };
    use dropsite_protocol::{BAO_CHUNK_GROUP_LOG, FolderOffer, PROTOCOL_VERSION_V2, TransferId};
    use dropsite_transfers::{FolderResumeReceiverPreparation, load_folder_resume_receiver};

    let recv = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(&recv.path().join("receive")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let sender = LocalIdentity::generate("sender").unwrap();
    let owner = LocalIdentity::generate("receiver").unwrap().device_id();
    let trust = FileTrustStore::open(recv.path().join("trust.cbor")).unwrap();
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: sender.device_id(),
            user_id: sender.user_id(),
            device_label: "sender".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let generation = trust
        .trust_generation(&sender.device_id())
        .unwrap()
        .unwrap();
    let cancel = AtomicBool::new(false);
    let data = vec![0x71; 8 * 1024 * 1024];
    let files: &[(&str, &[u8])] = &[("sub/file", &data), ("z-empty", b"")];
    for valid in [false, true] {
        let nonce = if valid { "11" } else { "22" }.repeat(16);
        let key = folder_resume_staging_key(owner, &nonce).unwrap();
        let (stage, manifest, tree_root, file_roots) =
            stage_verified_folder(&root, &budgets, &key, "project", files);
        let commitment = FolderResumeCommitment {
            id: FolderResumeId([7; 16]),
            sender: sender.device_id(),
            receiver: owner,
            offer: FolderOffer {
                version: PROTOCOL_VERSION_V2,
                transfer_id: TransferId([8; 16]),
                root_name: "project".into(),
                total_bytes: manifest.total_bytes(),
                file_count: manifest.files().len() as u64,
                dir_count: manifest.dirs().len() as u64,
                manifest_bytes: manifest.manifest_bytes(),
                manifest_hash: manifest.manifest_hash(),
                chunk_group_log: BAO_CHUNK_GROUP_LOG,
            },
            tree_root,
        };
        let mut pending = FolderResumeReceiverPreparation::begin(
            &stage,
            &manifest,
            commitment.clone(),
            generation,
            1,
            &budgets,
        )
        .unwrap();
        if !valid {
            assert!(pending.commit(&cancel).is_err());
            drop(stage);
            assert_eq!(
                recover_staging_for_receiver(&root, &key, &budgets, owner).unwrap(),
                RecoveryOutcome::CleanedUnjournaledStaging
            );
            continue;
        }
        let mut chunk = FolderResumeCatalogChunk {
            id: FolderResumeId([0; 16]),
            first_index: 0,
            roots: file_roots.as_flattened().into(),
        };
        assert!(pending.append(&chunk).is_err());
        chunk.id = commitment.id;
        pending.append(&chunk).unwrap();
        pending.commit(&cancel).unwrap();
        assert!(
            root.claim_folder_resume_stage(&key, owner, &budgets)
                .unwrap()
                .is_none()
        );
        drop(stage);

        let stage = root
            .claim_folder_resume_stage(&key, owner, &budgets)
            .unwrap()
            .unwrap();
        let (record, recovered, mut catalog) =
            load_folder_resume_receiver(&stage, &budgets, &cancel).unwrap();
        assert_eq!(record.commitment, commitment);
        assert_eq!(record.peer_trust_generation, generation);
        assert_eq!(recovered.manifest_hash(), manifest.manifest_hash());
        let mut root_bytes = [[0; 32]; 2];
        catalog.read_roots(0, &mut root_bytes).unwrap();
        assert_eq!(root_bytes.as_slice(), file_roots);
        drop(catalog);
        let stage_path = recv
            .path()
            .join("receive")
            .join(STAGING_DIR_NAME)
            .join(&key);
        exercise_interrupted_payload(&data, &root, owner, &key, &budgets, stage, &stage_path).await;
    }
}
