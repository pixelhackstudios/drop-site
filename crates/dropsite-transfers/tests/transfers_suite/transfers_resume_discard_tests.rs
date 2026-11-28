//! Retained single-file resume discard: durable invalidation and accounting.

use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;

use bao_tree::BaoTree;
use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::CreateOutboard;
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId};
use dropsite_transfers::{
    BudgetSnapshot, ConfinedReceiveRoot, ResourceBudgetManager, SingleFileResumeCheckpoint,
    TransferBudgetConfig, claim_retained_single_file_resume, initialize_single_file_resume,
    persist_single_file_resume_checkpoint, resume_staging_charge,
};

const KEY: &str = "a0112233445566778899aabbccddeeff";

/// A durable, unowned single-file resume stage with an empty checkpoint.
struct RetainedFixture {
    _temp: tempfile::TempDir,
    root: ConfinedReceiveRoot,
    stage: PathBuf,
    charge: u64,
}

fn retained_fixture() -> RetainedFixture {
    let temp = tempfile::tempdir().unwrap();
    let receive_dir = temp.path().join("receive");
    let root = ConfinedReceiveRoot::open(&receive_dir).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let sender = LocalIdentity::generate("sender").unwrap();
    let trust = FileTrustStore::open(temp.path().join("profile/trust.cbor")).unwrap();
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: sender.device_id(),
            user_id: sender.user_id(),
            device_label: "sender".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let data = vec![0x5au8; 64 * 1024];
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&data).unwrap();
    source.seek(SeekFrom::Start(0)).unwrap();
    let tree = BaoTree::new(data.len() as u64, dropsite_transfers::BAO_BLOCK_SIZE);
    let mut outboard = PreOrderOutboard {
        tree,
        data: tempfile::tempfile().unwrap(),
        root: blake3::hash(&[]),
    };
    outboard.init_from(&source).unwrap();
    let staged = root
        .create_staged_transfer(
            KEY,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let record = SingleFileResumeCheckpoint {
        staging_key: KEY.into(),
        commitment: FileResumeCommitment {
            id: FileResumeId([9; 16]),
            sender: sender.device_id(),
            receiver: LocalIdentity::generate("receiver").unwrap().device_id(),
            file_name: "discarded.bin".into(),
            total_bytes: data.len() as u64,
            bao_root: *outboard.root.as_bytes(),
        },
        peer_trust_generation: trust
            .trust_generation(&sender.device_id())
            .unwrap()
            .expect("durable trust generation"),
        checkpointed_prefix: 0,
        accepted_at_unix: 1,
    };
    let proof = initialize_single_file_resume(
        &staged,
        &record,
        budgets.try_acquire_open_file().unwrap(),
        &budgets,
    )
    .unwrap();
    persist_single_file_resume_checkpoint(
        &staged.transfer_dir,
        &staged.payload_file,
        &proof,
        &record,
        &budgets,
    )
    .unwrap();
    drop((staged, proof));
    RetainedFixture {
        stage: receive_dir.join(".dropsite-staging").join(KEY),
        _temp: temp,
        root,
        charge: resume_staging_charge(data.len() as u64).unwrap(),
    }
}

/// Total staging reservation. Retained bytes are a subset of it.
fn charged(budgets: &ResourceBudgetManager) -> u64 {
    budgets.snapshot().reserved_staging_bytes
}

/// Payload removal fails after discard starts. The eligibility record must
/// already be durably gone, so a restart cannot make the discarded transfer
/// retryable, and the remaining bytes must stay charged until removed.
#[test]
fn failed_discard_invalidates_eligibility_and_keeps_remnants_charged() {
    let fixture = retained_fixture();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let claim = claim_retained_single_file_resume(&fixture.root, KEY, &budgets).unwrap();
    assert_eq!(charged(&budgets), fixture.charge);
    // A non-empty directory in place of the payload makes file removal fail
    // portably.
    let payload = fixture.stage.join("payload.part");
    std::fs::remove_file(&payload).unwrap();
    std::fs::create_dir(&payload).unwrap();
    std::fs::write(payload.join("obstacle"), b"x").unwrap();

    let failure = claim.discard(&fixture.root).unwrap_err();
    assert!(
        !fixture.stage.join("resume.cbor").exists(),
        "discard left an eligible record: {failure:?}"
    );
    let restarted = ResourceBudgetManager::new(TransferBudgetConfig::default());
    assert!(claim_retained_single_file_resume(&fixture.root, KEY, &restarted).is_err());
    assert_eq!(restarted.snapshot(), BudgetSnapshot::default());
    assert_eq!(
        charged(&budgets),
        fixture.charge,
        "remnants left on disk without a reservation"
    );

    std::fs::remove_dir_all(&payload).unwrap();
    failure.retry(&fixture.root).unwrap();
    assert!(!fixture.stage.exists());
    assert_eq!(budgets.snapshot(), BudgetSnapshot::default());
}

fn sender_record(profile: &std::path::Path, id: u8) -> dropsite_transfers::SenderResumeRecord {
    let trust = FileTrustStore::open(profile.join("trust.cbor")).unwrap();
    let receiver = LocalIdentity::generate("receiver").unwrap();
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: receiver.device_id(),
            user_id: receiver.user_id(),
            device_label: "receiver".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    dropsite_transfers::SenderResumeRecord {
        commitment: FileResumeCommitment {
            id: FileResumeId([id; 16]),
            sender: LocalIdentity::generate("sender").unwrap().device_id(),
            receiver: receiver.device_id(),
            file_name: "source.bin".into(),
            total_bytes: 1024,
            bao_root: [id; 32],
        },
        receiver_trust_generation: trust
            .trust_generation(&receiver.device_id())
            .unwrap()
            .expect("durable trust generation"),
        source_path: profile.join("source.bin"),
        accepted_at_unix: 1,
    }
}

/// A record interrupted during creation, or any other undecodable entry, must
/// not block admission of unrelated sender records for the profile.
#[test]
fn interrupted_sender_record_does_not_block_new_records() {
    let profile = tempfile::tempdir().unwrap();
    let store = dropsite_transfers::SenderResumeStore::open(profile.path()).unwrap();
    let dir = profile.path().join(".dropsite-resume");
    // Pre-fix creation wrote the final name directly; a crash left it truncated.
    std::fs::write(dir.join(format!("{}.cbor", "11".repeat(16))), [0xa4, 0x01]).unwrap();
    std::fs::write(dir.join(format!("{}.cbor.tmp", "22".repeat(16))), [0x00]).unwrap();
    let record = sender_record(profile.path(), 0x33);
    store.create(&record).unwrap();
    assert_eq!(store.read(record.commitment.id).unwrap(), Some(record));
    let mut names = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| !name.starts_with(".resume.lock"))
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, vec![format!("{}.cbor", "33".repeat(16))]);
}
