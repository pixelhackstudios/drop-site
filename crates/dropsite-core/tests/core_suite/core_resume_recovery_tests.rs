use std::sync::Arc;

use dropsite_core::{BudgetSnapshot, CoreConfig, RecoveryOutcome, start_core_with_config};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId};
use dropsite_transfers::{
    ConfinedReceiveRoot, ResourceBudgetManager, SingleFileResumeCheckpoint, TransferBudgetConfig,
    initialize_single_file_resume, resume_staging_charge,
};
use dropsite_transport::{InterfacePolicy, LanTransportConfig};

#[tokio::test]
async fn core_startup_claims_and_charges_eligible_dormant_resume() {
    let temp = tempfile::tempdir().unwrap();
    let receive_dir = temp.path().join("received");
    let trust_path = temp.path().join("trust.cbor");
    let root = ConfinedReceiveRoot::open(&receive_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let sender = LocalIdentity::generate("sender").unwrap();
    let receiver = LocalIdentity::generate("receiver").unwrap();
    let trust = Arc::new(FileTrustStore::open(trust_path).unwrap());
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: sender.device_id(),
            user_id: sender.user_id(),
            device_label: "sender".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let key = "66778899aabbccddeeff001122334455";
    let staged = root
        .create_staged_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let record = SingleFileResumeCheckpoint {
        staging_key: key.into(),
        commitment: FileResumeCommitment {
            id: FileResumeId([0x29; 16]),
            sender: sender.device_id(),
            receiver: receiver.device_id(),
            file_name: "pending.bin".into(),
            total_bytes: 64 * 1024,
            bao_root: [5; 32],
        },
        peer_trust_generation: trust
            .trust_generation(&sender.device_id())
            .unwrap()
            .unwrap(),
        checkpointed_prefix: 0,
        accepted_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    let proof = initialize_single_file_resume(
        &staged,
        &record,
        budgets.try_acquire_open_file().unwrap(),
        &budgets,
    )
    .unwrap();
    drop((proof, staged, root, budgets));

    let core = start_core_with_config(
        receiver,
        trust,
        CoreConfig {
            transport: LanTransportConfig {
                enable_mdns: false,
                interface_policy: InterfacePolicy::LoopbackOnly,
                ..Default::default()
            },
            receive_dir: Some(receive_dir),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        core.budget_snapshot().retained_staging_bytes,
        resume_staging_charge(64 * 1024).unwrap()
    );
    core.shutdown().await;
}

#[tokio::test]
async fn core_startup_discards_resume_after_external_trust_revocation() {
    let temp = tempfile::tempdir().unwrap();
    let receive_dir = temp.path().join("received");
    let root = ConfinedReceiveRoot::open(&receive_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let sender = LocalIdentity::generate("sender").unwrap();
    let receiver = LocalIdentity::generate("receiver").unwrap();
    let trust_path = temp.path().join("trust.cbor");
    let trust = Arc::new(FileTrustStore::open(&trust_path).unwrap());
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: sender.device_id(),
            user_id: sender.user_id(),
            device_label: "sender".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let key = "778899aabbccddeeff00112233445566";
    let staged = root
        .create_staged_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let record = SingleFileResumeCheckpoint {
        staging_key: key.into(),
        commitment: FileResumeCommitment {
            id: FileResumeId([0x44; 16]),
            sender: sender.device_id(),
            receiver: receiver.device_id(),
            file_name: "revoked.bin".into(),
            total_bytes: 1024,
            bao_root: [7; 32],
        },
        peer_trust_generation: trust
            .trust_generation(&sender.device_id())
            .unwrap()
            .unwrap(),
        checkpointed_prefix: 0,
        accepted_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    let proof = initialize_single_file_resume(
        &staged,
        &record,
        budgets.try_acquire_open_file().unwrap(),
        &budgets,
    )
    .unwrap();
    drop((proof, staged, root, budgets));
    let external = FileTrustStore::open(&trust_path).unwrap();
    assert!(external.revoke_device(&sender.device_id()).unwrap());

    let core = start_core_with_config(
        receiver,
        trust,
        CoreConfig {
            transport: LanTransportConfig {
                enable_mdns: false,
                interface_policy: InterfacePolicy::LoopbackOnly,
                ..Default::default()
            },
            receive_dir: Some(receive_dir.clone()),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(core.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core.retained_resume_count().await, 0);
    assert!(!receive_dir.join(".dropsite-staging").join(key).exists());
    assert!(
        core.snapshot()
            .startup_recovery_outcomes
            .iter()
            .any(|item| {
                item.staging_key == key
                    && item.outcome == RecoveryOutcome::DiscardedIneligibleResume
            })
    );
    core.shutdown().await;
}
