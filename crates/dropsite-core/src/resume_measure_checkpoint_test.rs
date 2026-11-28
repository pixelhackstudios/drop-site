//! Checkpoint persistence latency and checkpoint spacing measurements (M1.4).
//! Ignored in routine gates. See `resume_measure_test` for the conventions.

use std::io::Write;
use std::time::{Duration, Instant};

use dropsite_identity::{LocalIdentity, TrustStore};
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId};
use dropsite_transfers::{
    ConfinedReceiveRoot, ResourceBudgetManager, SingleFileResumeCheckpoint, TransferBudgetConfig,
    initialize_single_file_resume, persist_single_file_resume_checkpoint,
};

use crate::resume_integration_test::{config, trust, until};
use crate::resume_measure_test::{filesystem_of, percentiles};
use crate::{CoreCommand, TransferState, start_core_with_config};

const MIB: u64 = 1024 * 1024;
const BATCH: u64 = 4 * MIB;

/// One production checkpoint persist after each 4 MiB of newly written
/// payload: payload and proof sync, record write and sync, rename, and
/// directory sync.
#[test]
#[ignore = "measurement"]
fn measure_checkpoint_persist_latency() {
    let dir = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(&dir.path().join("receive")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let sender = LocalIdentity::generate("sender").unwrap();
    let trust = trust(&dir.path().join("profile"), &sender);
    let batches = 64u64;
    let key = "c0112233445566778899aabbccddeeff";
    let mut staged = root
        .create_staged_transfer(
            key,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let mut record = SingleFileResumeCheckpoint {
        staging_key: key.into(),
        commitment: FileResumeCommitment {
            id: FileResumeId([5; 16]),
            sender: sender.device_id(),
            receiver: LocalIdentity::generate("receiver").unwrap().device_id(),
            file_name: "measured.bin".into(),
            total_bytes: batches * BATCH,
            bao_root: [0; 32],
        },
        peer_trust_generation: trust
            .trust_generation(&sender.device_id())
            .unwrap()
            .unwrap(),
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
    let batch = vec![0x6bu8; BATCH as usize];
    let mut samples = Vec::new();
    let started = Instant::now();
    for index in 1..=batches {
        staged.payload_file.write_all(&batch).unwrap();
        record.checkpointed_prefix = index * BATCH;
        let persisted = Instant::now();
        persist_single_file_resume_checkpoint(
            &staged.transfer_dir,
            &staged.payload_file,
            &proof,
            &record,
            &budgets,
        )
        .unwrap();
        samples.push(persisted.elapsed());
    }
    let total = started.elapsed();
    let persist_total: Duration = samples.iter().sum();
    println!(
        "measure: case=checkpoint_persist fs={} batch_bytes={BATCH} {} persist_share_pct={:.1} \
         write_plus_persist_mib_s={:.1}",
        filesystem_of(dir.path()),
        percentiles(samples),
        100.0 * persist_total.as_secs_f64() / total.as_secs_f64(),
        (batches * BATCH) as f64 / MIB as f64 / total.as_secs_f64(),
    );
}

/// Time between durable checkpoints on a throttled stream. The receiver
/// checkpoints by bytes only, so the spacing scales inversely with rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement"]
async fn measure_checkpoint_spacing_on_throttled_stream() {
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let (alice_id, bob_id) = (
        LocalIdentity::generate("alice").unwrap(),
        LocalIdentity::generate("bob").unwrap(),
    );
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    let mut sender_config = config(alice.path());
    // One 256 KiB slab per 100 ms bounds the source at about 2.5 MiB/s.
    sender_config.stream_io_fault_hooks.read_delay_ms = 100;
    let sender = start_core_with_config(alice_id, alice_trust, sender_config)
        .await
        .unwrap();
    let receiver = start_core_with_config(bob_id, bob_trust, config(bob.path()))
        .await
        .unwrap();
    let source = alice.path().join("payload.bin");
    let bytes = 24 * MIB;
    std::fs::write(&source, vec![9u8; bytes as usize]).unwrap();
    let ticket = receiver.snapshot().connection_ticket;
    assert!(
        sender
            .send(
                1,
                CoreCommand::SendFile {
                    ticket,
                    source_path: source
                }
            )
            .await
            .accepted
    );
    let offered = until("offer", || {
        receiver
            .snapshot()
            .pending_transfer_offers
            .keys()
            .next()
            .copied()
    })
    .await;
    receiver
        .send(
            2,
            CoreCommand::RespondToTransferOffer {
                local_id: offered,
                accept: true,
            },
        )
        .await;
    let staging = bob.path().join("receive/.dropsite-staging");
    until("active", || {
        receiver
            .snapshot()
            .active_transfers
            .contains_key(&offered)
            .then_some(())
    })
    .await;
    let started = Instant::now();
    let mut last: Option<Vec<u8>> = None;
    let mut changes = Vec::new();
    while receiver.snapshot().active_transfers.contains_key(&offered) {
        let record = std::fs::read_dir(&staging).ok().and_then(|entries| {
            entries
                .filter_map(Result::ok)
                .find_map(|entry| std::fs::read(entry.path().join("resume.cbor")).ok())
        });
        if record.is_some() && record != last {
            changes.push(started.elapsed());
            last = record;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let elapsed = started.elapsed();
    let terminal = receiver
        .snapshot()
        .terminal_transfers
        .back()
        .cloned()
        .unwrap();
    assert!(matches!(
        terminal.view.state,
        TransferState::Completed { .. }
    ));
    let intervals = changes
        .windows(2)
        .map(|pair| pair[1] - pair[0])
        .collect::<Vec<_>>();
    println!(
        "measure: case=checkpoint_spacing fs={} bytes={bytes} batch_bytes={BATCH} elapsed_ms={} \
         rate_mib_s={:.2} records_observed={} {}",
        filesystem_of(bob.path()),
        elapsed.as_millis(),
        bytes as f64 / MIB as f64 / elapsed.as_secs_f64(),
        changes.len(),
        percentiles(intervals),
    );
    sender.shutdown().await;
    receiver.shutdown().await;
}
