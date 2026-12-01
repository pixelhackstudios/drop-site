//! Same-host folder transfer measurements with both peers in one process.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dropsite_identity::LocalIdentity;

use crate::resume_integration_test::{config, trust};
use crate::resume_measure_test::{cpu_ms, filesystem_of, same_contents, vmhwm_kib, write_pattern};
use crate::{CoreCommand, TransferState, start_core_with_config};

fn disk_io() -> (u64, u64) {
    let proc_io = fs::read_to_string("/proc/self/io").unwrap();
    let counter = |field| {
        proc_io
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap()
    };
    (counter("read_bytes:"), counter("write_bytes:"))
}

async fn sample_until<T>(mut sample: impl FnMut() -> Option<T>) -> T {
    tokio::time::timeout(Duration::from_secs(600), async {
        loop {
            if let Some(value) = sample() {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("folder measurement did not reach the expected state")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "explicit release-mode ext4 measurement"]
async fn measure_folder_transfer() {
    const MIB: u64 = 1024 * 1024;
    let scenario = std::env::var("DROPSITE_FOLDER_MEASURE").unwrap_or_else(|_| "512m".into());
    let (count, file_bytes) = match scenario.as_str() {
        "512m" => (1, 512 * MIB),
        "4x128m" => (4, 128 * MIB),
        "2g" => (4, 512 * MIB),
        "10k" => (10_000, 64),
        "100k" => (100_000, 64),
        _ => panic!("unknown folder measurement workload"),
    };
    let resume = std::env::var_os("DROPSITE_FOLDER_MEASURE_ORDINARY").is_none();
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let source = alice.path().join("source");
    let receive = bob.path().join("receive");
    let staging = receive.join(".dropsite-staging");
    fs::create_dir(&source).unwrap();
    for index in 0..count {
        let path = source.join(format!("{index:06}"));
        if file_bytes >= MIB {
            write_pattern(&path, file_bytes);
        } else {
            fs::write(path, [index as u8; 64]).unwrap();
        }
    }
    let (alice_id, bob_id) = (
        LocalIdentity::generate("alice").unwrap(),
        LocalIdentity::generate("bob").unwrap(),
    );
    let (alice_trust, bob_trust) = (trust(alice.path(), &bob_id), trust(bob.path(), &alice_id));
    let (mut alice_config, mut bob_config) = (config(alice.path()), config(bob.path()));
    alice_config.advertise_folder_resume = resume;
    bob_config.advertise_folder_resume = resume;
    let ack = Arc::new(Mutex::new(None));
    bob_config.before_folder_resume_ack = Some(Arc::new({
        let ack = ack.clone();
        move || {
            let arrived = Instant::now();
            let path = fs::read_dir(&staging)
                .unwrap()
                .map(Result::unwrap)
                .find(|entry| entry.path().is_dir())
                .unwrap()
                .path()
                .join("manifest.cbor");
            let archive = fs::metadata(path).unwrap();
            *ack.lock().unwrap() = Some((arrived, archive.len(), archive.blocks() * 512));
            true
        }
    }));
    let sender = start_core_with_config(alice_id, alice_trust, alice_config)
        .await
        .unwrap();
    let receiver = start_core_with_config(bob_id, bob_trust, bob_config)
        .await
        .unwrap();

    let (read_before, written_before) = disk_io();
    let cpu_before = cpu_ms();
    let started = Instant::now();
    assert!(
        sender
            .send(
                1,
                CoreCommand::SendFolder {
                    ticket: receiver.snapshot().connection_ticket,
                    source_path: source.clone(),
                },
            )
            .await
            .accepted
    );
    let local_id = sample_until(|| {
        assert!(
            sender.snapshot().terminal_transfers.is_empty(),
            "{:?}",
            sender.snapshot().terminal_transfers
        );
        receiver
            .snapshot()
            .pending_transfer_offers
            .keys()
            .next()
            .copied()
    })
    .await;
    let consent = Instant::now();
    assert!(
        receiver
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let mut first_visible = None;
    let received = sample_until(|| {
        let snapshot = receiver.snapshot();
        if first_visible.is_none()
            && snapshot
                .active_transfers
                .values()
                .any(|view| view.bytes_transferred > 0)
        {
            first_visible = Some(consent.elapsed().as_millis());
        }
        snapshot.terminal_transfers.back().cloned()
    })
    .await;
    let sent = sample_until(|| sender.snapshot().terminal_transfers.back().cloned()).await;
    let elapsed = started.elapsed();
    let (read_after, written_after) = disk_io();
    let (cpu, rss) = (cpu_ms() - cpu_before, vmhwm_kib());
    let ack = *ack.lock().unwrap();
    eprintln!(
        "measure: scenario={scenario} resume={resume} fs={} files={count} payload_bytes={} total_ms={} consent_to_pre_ack_ms={:?} consent_to_first_visible_payload_ms={first_visible:?} receiver_archive_bytes={:?} receiver_archive_allocated_bytes={:?} catalog_root_bytes={} peak_rss_kib={rss} cpu_ms={cpu} process_read_bytes={} process_write_bytes={} received={:?} sent={:?}",
        filesystem_of(alice.path()),
        count * file_bytes,
        elapsed.as_millis(),
        ack.map(|(time, _, _)| time.duration_since(consent).as_millis()),
        ack.map(|(_, bytes, _)| bytes),
        ack.map(|(_, _, bytes)| bytes),
        if resume { count * 32 } else { 0 },
        read_after - read_before,
        written_after - written_before,
        received.view.state,
        sent.view.state,
    );
    assert_eq!(ack.is_some(), resume);
    assert!(matches!(
        received.view.state,
        TransferState::Completed { .. }
    ));
    assert!(matches!(sent.view.state, TransferState::Completed { .. }));
    assert_eq!(received.view.bytes_transferred, count * file_bytes);
    let destination = receive.join("source");
    assert_eq!(fs::read_dir(&destination).unwrap().count(), count as usize);
    for index in 0..count {
        let name = format!("{index:06}");
        let left = source.join(&name);
        let right = destination.join(&name);
        if file_bytes >= MIB {
            assert!(same_contents(&left, &right), "{name}");
        } else {
            assert_eq!(fs::read(left).unwrap(), fs::read(right).unwrap(), "{name}");
        }
    }
    sender.shutdown().await;
    receiver.shutdown().await;
}
