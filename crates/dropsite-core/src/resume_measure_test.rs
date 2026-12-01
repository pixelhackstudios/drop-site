//! M1.4 single-file resume measurements. Ignored in routine gates; run
//! explicitly with `--ignored --nocapture`. Every result line starts with
//! `measure:`. All storage, including `tempfile` and the sender's temporary
//! outboard, lives under `std::env::temp_dir()`; run with `TMPDIR` on the file
//! system being measured. Linux `/proc` supplies CPU time and peak RSS.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore};

use crate::resume_integration_test::{config, interrupt, trust, until};
use crate::{CoreCommand, TransferState, start_core_with_config};

const MIB: u64 = 1024 * 1024;

pub(crate) fn filesystem_of(path: &Path) -> String {
    let path = std::fs::canonicalize(path).unwrap();
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    mounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (_, mount, fs) = (fields.next()?, fields.next()?, fields.next()?);
            path.starts_with(mount)
                .then(|| (mount.len(), fs.to_owned()))
        })
        .max()
        .map_or_else(|| "unknown".into(), |(_, fs)| fs)
}

/// Process user plus system CPU time in milliseconds (`CLK_TCK` = 100).
pub(crate) fn cpu_ms() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let fields: Vec<_> = stat
        .rsplit(')')
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    (fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()) * 10
}

pub(crate) fn vmhwm_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|value| value.trim().trim_end_matches(" kB").parse().ok())
        .unwrap_or(0)
}

pub(crate) fn percentiles(mut samples: Vec<Duration>) -> String {
    samples.sort();
    let at = |q: f64| samples[((samples.len() - 1) as f64 * q).round() as usize];
    format!(
        "n={} min_us={} p50_us={} p95_us={} max_us={}",
        samples.len(),
        samples[0].as_micros(),
        at(0.5).as_micros(),
        at(0.95).as_micros(),
        samples[samples.len() - 1].as_micros()
    )
}

/// Write a deterministic pattern in 1 MiB chunks to keep test memory flat.
pub(crate) fn write_pattern(path: &Path, bytes: u64) {
    use std::io::Write;
    let mut file = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
    let chunk = (0..MIB).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    for _ in 0..bytes / MIB {
        file.write_all(&chunk).unwrap();
    }
}

pub(crate) fn same_contents(left: &Path, right: &Path) -> bool {
    use std::io::Read;
    let (mut a, mut b) = (
        std::fs::File::open(left).unwrap(),
        std::fs::File::open(right).unwrap(),
    );
    let (mut x, mut y) = (vec![0; MIB as usize], vec![0; MIB as usize]);
    loop {
        let n = a.read(&mut x).unwrap();
        let m = b.read(&mut y).unwrap();
        if n != m || x[..n] != y[..m] {
            return false;
        }
        if n == 0 {
            return true;
        }
    }
}

async fn transfer(resume: bool, bytes: u64) {
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let (alice_id, bob_id) = (
        LocalIdentity::generate("alice").unwrap(),
        LocalIdentity::generate("bob").unwrap(),
    );
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    let mut sender_config = config(alice.path());
    let mut receiver_config = config(bob.path());
    sender_config.advertise_file_resume = resume;
    receiver_config.advertise_file_resume = resume;
    let sender = start_core_with_config(alice_id, alice_trust, sender_config)
        .await
        .unwrap();
    let receiver = start_core_with_config(bob_id, bob_trust, receiver_config)
        .await
        .unwrap();
    let source = alice.path().join("payload.bin");
    write_pattern(&source, bytes);
    let started_cpu = cpu_ms();
    let started = Instant::now();
    let ticket = receiver.snapshot().connection_ticket;
    assert!(
        sender
            .send(
                1,
                CoreCommand::SendFile {
                    ticket,
                    source_path: source.clone()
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
    let terminal = tokio::time::timeout(Duration::from_secs(600), async {
        loop {
            if let Some(record) = receiver.snapshot().terminal_transfers.back().cloned() {
                return record;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let elapsed = started.elapsed();
    let cpu = cpu_ms() - started_cpu;
    assert!(
        matches!(terminal.view.state, TransferState::Completed { .. }),
        "{:?}",
        terminal.view.state
    );
    assert!(same_contents(
        &source,
        &bob.path().join("receive/payload.bin")
    ));
    println!(
        "measure: case=transfer resume={resume} fs={} bytes={bytes} elapsed_ms={} \
         throughput_mib_s={:.1} process_cpu_ms={cpu} checkpoints={} vmhwm_kib={}",
        filesystem_of(bob.path()),
        elapsed.as_millis(),
        bytes as f64 / MIB as f64 / elapsed.as_secs_f64(),
        if resume { bytes.div_ceil(4 * MIB) } else { 0 },
        vmhwm_kib(),
    );
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement"]
async fn measure_transfer_256mib_without_resume() {
    transfer(false, 256 * MIB).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement"]
async fn measure_transfer_256mib_with_resume_checkpoints() {
    transfer(true, 256 * MIB).await;
}

/// Repair bytes against missing bytes, and retained storage against its charge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement"]
async fn measure_retry_repair_and_retained_storage() {
    use std::os::unix::fs::MetadataExt;
    let interrupted = interrupt(false).await;
    let (sender, receiver) = interrupted.restart().await;
    let stage = interrupted
        .bob
        .path()
        .join("receive/.dropsite-staging")
        .join(&interrupted.record.staging_key);
    let (mut logical, mut allocated) = (0, 0);
    for entry in std::fs::read_dir(&stage).unwrap() {
        let meta = entry.unwrap().metadata().unwrap();
        logical += meta.len();
        allocated += meta.blocks() * 512;
    }
    let total = interrupted.payload.len() as u64;
    let reserved = receiver.budget_snapshot().reserved_staging_bytes;
    println!(
        "measure: case=retained_storage fs={} total_bytes={total} checkpointed={} \
         stage_logical_bytes={logical} stage_allocated_bytes={allocated} reserved_charge_bytes={reserved}",
        filesystem_of(&stage),
        interrupted.record.checkpointed_prefix,
    );
    let started = Instant::now();
    let state = sender
        .retry_file(
            &receiver.snapshot().connection_ticket,
            interrupted.record.commitment.id,
        )
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert!(
        matches!(state, TransferState::Completed { .. }),
        "{state:?}"
    );
    let received = until("receiver terminal", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    let sent = sender
        .snapshot()
        .terminal_transfers
        .back()
        .cloned()
        .unwrap();
    let missing = total - interrupted.record.checkpointed_prefix;
    let payload = received.view.resume_payload_bytes.unwrap();
    let stream = sent.view.resume_stream_bytes.unwrap();
    println!(
        "measure: case=retry_repair missing_bytes={missing} authenticated_payload_bytes={payload} \
         sender_bao_stream_bytes={stream} proof_overhead_bytes={} retry_elapsed_ms={} \
         reserved_after_bytes={}",
        stream - payload,
        elapsed.as_millis(),
        receiver.budget_snapshot().reserved_staging_bytes,
    );
    assert_eq!(payload, missing);
    sender.shutdown().await;
    receiver.shutdown().await;
}

/// Sender-side outboard reconstruction for a retry, through the production builder.
#[test]
#[ignore = "measurement"]
fn measure_sender_outboard_rebuild_256mib() {
    use dropsite_transfers::{
        DiskBackedOutboard, ResourceBudgetManager, SENDER_PREP_BUFFER_BYTES, TransferBudgetConfig,
    };
    use std::sync::atomic::{AtomicBool, AtomicU64};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.bin");
    let bytes = 256 * MIB;
    std::fs::write(
        &path,
        (0..bytes).map(|i| (i % 253) as u8).collect::<Vec<_>>(),
    )
    .unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let started_cpu = cpu_ms();
    let started = Instant::now();
    let outboard = DiskBackedOutboard::build_from_open_file(
        &file,
        bytes,
        &AtomicBool::new(false),
        &AtomicU64::new(0),
        None,
        budgets.try_acquire_open_file().unwrap(),
        budgets.try_acquire_open_file().unwrap(),
        budgets
            .try_reserve_buffer_bytes(SENDER_PREP_BUFFER_BYTES)
            .unwrap(),
        budgets.try_acquire_hash_worker().unwrap(),
    )
    .unwrap();
    let elapsed = started.elapsed();
    println!(
        "measure: case=outboard_rebuild fs={} bytes={bytes} elapsed_ms={} throughput_mib_s={:.1} \
         process_cpu_ms={} outboard_bytes={}",
        filesystem_of(dir.path()),
        elapsed.as_millis(),
        bytes as f64 / MIB as f64 / elapsed.as_secs_f64(),
        cpu_ms() - started_cpu,
        dropsite_transfers::expected_outboard_bytes(bytes),
    );
    drop(outboard);
}

/// External revocation (another process) to observed cancellation, during streaming.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement"]
async fn measure_external_revocation_observation_latency() {
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let (alice_id, bob_id) = (
        LocalIdentity::generate("alice").unwrap(),
        LocalIdentity::generate("bob").unwrap(),
    );
    let alice_device = alice_id.device_id();
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    let mut sender_config = config(alice.path());
    sender_config.stream_io_fault_hooks.read_delay_ms = 10;
    let sender = start_core_with_config(alice_id, alice_trust, sender_config)
        .await
        .unwrap();
    let receiver = start_core_with_config(bob_id, bob_trust, config(bob.path()))
        .await
        .unwrap();
    let source = alice.path().join("payload.bin");
    std::fs::write(&source, vec![3u8; 32 * MIB as usize]).unwrap();
    let other_process = FileTrustStore::open(bob.path().join("trust.cbor")).unwrap();
    let record = other_process.get(&alice_device).unwrap().unwrap();
    let mut samples = Vec::new();
    for round in 0..10u64 {
        let ticket = receiver.snapshot().connection_ticket;
        let sent = sender
            .send(
                round * 2 + 1,
                CoreCommand::SendFile {
                    ticket,
                    source_path: source.clone(),
                },
            )
            .await;
        assert!(sent.accepted, "{sent:?}");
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
                round * 2 + 2,
                CoreCommand::RespondToTransferOffer {
                    local_id: offered,
                    accept: true,
                },
            )
            .await;
        until("payload received", || {
            receiver
                .snapshot()
                .active_transfers
                .get(&offered)
                .filter(|view| view.bytes_transferred > 0)
                .map(|_| ())
        })
        .await;
        let revoked = Instant::now();
        assert!(other_process.revoke_device(&alice_device).unwrap());
        until("cancelled", || {
            (!receiver.snapshot().active_transfers.contains_key(&offered)).then_some(())
        })
        .await;
        samples.push(revoked.elapsed());
        other_process.trust_device(record.clone()).unwrap();
        // Let the sender observe its own terminal state before the next round.
        until("sender idle", || {
            sender.snapshot().active_transfers.is_empty().then_some(())
        })
        .await;
    }
    println!(
        "measure: case=external_revocation_to_cancel fs={} interval_ms=100 {}",
        filesystem_of(bob.path()),
        percentiles(samples)
    );
    sender.shutdown().await;
    receiver.shutdown().await;
}

/// Uncontended persistent trust-generation reads, which synchronize the directory.
#[test]
#[ignore = "measurement"]
fn measure_trust_generation_read_latency() {
    let dir = tempfile::tempdir().unwrap();
    let peer = LocalIdentity::generate("peer").unwrap();
    let store: Arc<dyn TrustStore> = trust(dir.path(), &peer);
    let id = peer.device_id();
    let mut samples = Vec::new();
    for _ in 0..200 {
        let started = Instant::now();
        assert!(store.trust_generation(&id).unwrap().is_some());
        samples.push(started.elapsed());
    }
    let mut members = Vec::new();
    for _ in 0..200 {
        let started = Instant::now();
        assert!(store.is_trusted(&id).unwrap());
        members.push(started.elapsed());
    }
    println!(
        "measure: case=trust_generation_read fs={} {}",
        filesystem_of(dir.path()),
        percentiles(samples)
    );
    println!(
        "measure: case=trust_membership_read fs={} {}",
        filesystem_of(dir.path()),
        percentiles(members)
    );
}
