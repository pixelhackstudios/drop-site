//! Checkpoint policy: 4 MiB or two seconds, whichever comes first (owner
//! decision D3).

use std::time::{Duration, Instant};

use dropsite_identity::LocalIdentity;

use crate::resume_integration_test::{config, trust, until};
use crate::{CoreCommand, start_core_with_config};

const MIB: u64 = 1024 * 1024;

/// On a slow stream, durable progress must not wait for 4 MiB. At about
/// 1 MiB/s the byte trigger alone would first checkpoint after roughly 4 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_stream_checkpoints_within_the_time_trigger() {
    let received = first_checkpoint_after(250).await;
    // The throttle caps arrival at about 2 MiB per 2 s, so the margin covers
    // snapshot progress lag, slab granularity and persist time. A slower host
    // only lowers the figure. Under the byte-only policy this measured
    // 4,177,920 bytes; with the time trigger, 1,966,080.
    assert!(
        received < 3 * MIB,
        "first checkpoint waited for the byte trigger: {received} bytes"
    );
}

/// Bytes the receiver had when its first durable checkpoint appeared, with
/// the sender reading one 256 KiB slab per `read_delay_ms`.
async fn first_checkpoint_after(read_delay_ms: u64) -> u64 {
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let (alice_id, bob_id) = (
        LocalIdentity::generate("alice").unwrap(),
        LocalIdentity::generate("bob").unwrap(),
    );
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    let mut sender_config = config(alice.path());
    sender_config.stream_io_fault_hooks.read_delay_ms = read_delay_ms;
    let sender = start_core_with_config(alice_id, alice_trust, sender_config)
        .await
        .unwrap();
    let receiver = start_core_with_config(bob_id, bob_trust, config(bob.path()))
        .await
        .unwrap();
    let source = alice.path().join("payload.bin");
    std::fs::write(&source, vec![3u8; (8 * MIB) as usize]).unwrap();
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
    let record = || {
        std::fs::read_dir(&staging).ok().and_then(|entries| {
            entries
                .filter_map(Result::ok)
                .find_map(|entry| std::fs::read(entry.path().join("resume.cbor")).ok())
        })
    };
    let initial = until("initial record", record).await;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(15);
    let received_at_first_checkpoint = loop {
        assert!(Instant::now() < deadline, "no checkpoint observed");
        let received = receiver
            .snapshot()
            .active_transfers
            .get(&offered)
            .map(|view| view.bytes_transferred)
            .expect("transfer still active");
        if record().is_some_and(|current| current != initial) {
            break received;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let elapsed = started.elapsed();
    eprintln!(
        "read-delay-ms={read_delay_ms} first-checkpoint-ms={} received-bytes={received_at_first_checkpoint}",
        elapsed.as_millis()
    );
    sender.shutdown().await;
    receiver.shutdown().await;
    received_at_first_checkpoint
}
