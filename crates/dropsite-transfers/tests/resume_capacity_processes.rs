//! Sender resume retention limits under contention from separate OS
//! processes sharing one profile (acceptance: multi-process capacity).
//!
//! The parent re-executes this test binary as child processes. Each child
//! opens its own `SenderResumeStore` and tries to create one record for the
//! same receiver once a start file appears.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use dropsite_identity::{DeviceId, FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId};
use dropsite_transfers::{
    MAX_RESUME_RECORDS_PER_PEER, SenderResumeRecord, SenderResumeStore, TransferError,
};

const CHILD_ENV: &str = "DROPSITE_RESUME_CAPACITY_CHILD";
const CHILDREN: u8 = 8;

#[test]
fn child_creates_one_sender_record() {
    let Ok(spec) = std::env::var(CHILD_ENV) else {
        return;
    };
    let mut parts = spec.splitn(3, '|');
    let profile = Path::new(parts.next().unwrap());
    let index: u8 = parts.next().unwrap().parse().unwrap();
    let trust = FileTrustStore::open(profile.join("trust.cbor")).unwrap();
    let peer = trust.list_trusted().unwrap()[0].device_id;
    let generation = trust.trust_generation(&peer).unwrap().unwrap();
    let start = profile.join("start");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !start.exists() {
        assert!(Instant::now() < deadline, "start signal missing");
        std::thread::sleep(Duration::from_millis(1));
    }
    let store = SenderResumeStore::open(profile).unwrap();
    let outcome = store.create(&SenderResumeRecord {
        commitment: FileResumeCommitment {
            id: FileResumeId([index + 1; 16]),
            sender: DeviceId::from_ed25519_bytes([1; 32]),
            receiver: peer,
            file_name: format!("file-{index}.bin"),
            total_bytes: 1,
            bao_root: [0; 32],
        },
        receiver_trust_generation: generation,
        source_path: profile.join(format!("file-{index}.bin")),
        accepted_at_unix: 1,
    });
    match outcome {
        Ok(()) => println!("OUTCOME=created"),
        Err(TransferError::ResumeCapacityExhausted(_)) => println!("OUTCOME=exhausted"),
        Err(other) => panic!("unexpected: {other}"),
    }
}

#[test]
fn separate_processes_cannot_exceed_the_per_peer_limit() {
    if std::env::var(CHILD_ENV).is_ok() {
        return;
    }
    let profile = tempfile::tempdir().unwrap();
    let peer = LocalIdentity::generate("peer").unwrap();
    FileTrustStore::open(profile.path().join("trust.cbor"))
        .unwrap()
        .trust_device(TrustedDeviceRecord {
            device_id: peer.device_id(),
            user_id: peer.user_id(),
            device_label: "peer".into(),
            trusted_at_unix: 1,
        })
        .unwrap();
    let exe = std::env::current_exe().unwrap();
    let children = (0..CHILDREN)
        .map(|index| {
            Command::new(&exe)
                .args(["--exact", "child_creates_one_sender_record", "--nocapture"])
                .env(CHILD_ENV, format!("{}|{index}|", profile.path().display()))
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect::<Vec<_>>();
    std::thread::sleep(Duration::from_millis(200));
    std::fs::write(profile.path().join("start"), b"").unwrap();
    let mut created = 0;
    let mut exhausted = 0;
    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        created += stdout.matches("OUTCOME=created").count();
        exhausted += stdout.matches("OUTCOME=exhausted").count();
    }
    eprintln!("processes={CHILDREN} created={created} exhausted={exhausted}");
    assert_eq!(created, MAX_RESUME_RECORDS_PER_PEER);
    assert_eq!(created + exhausted, CHILDREN as usize);
    let remaining = SenderResumeStore::open(profile.path())
        .unwrap()
        .retain(|_| true)
        .unwrap();
    assert_eq!(remaining.len(), MAX_RESUME_RECORDS_PER_PEER);
}
