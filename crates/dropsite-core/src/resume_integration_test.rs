use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use dropsite_identity::{
    EphemeralSecretStore, FileTrustStore, LocalIdentity, SecretStore, TrustStore,
    TrustedDeviceRecord,
};
use dropsite_transport::{InterfacePolicy, LanTransportConfig};

use crate::{CoreCommand, CoreConfig, TransferState, start_core_with_config};

async fn until<T>(label: &str, mut check: impl FnMut() -> Option<T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(value) = check() {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
}

fn config(profile: &Path) -> CoreConfig {
    std::fs::create_dir_all(profile.join("receive")).unwrap();
    let mut config = CoreConfig {
        transport: LanTransportConfig {
            enable_mdns: false,
            interface_policy: InterfacePolicy::LoopbackOnly,
            ..Default::default()
        },
        receive_dir: Some(profile.join("receive")),
        resume_state_dir: Some(profile.to_path_buf()),
        advertise_file_resume: true,
        ..Default::default()
    };
    config.transfer_budgets.min_free_space_bytes = 1024;
    config
}

fn trust(profile: &Path, peer: &LocalIdentity) -> Arc<FileTrustStore> {
    let trust = Arc::new(FileTrustStore::open(profile.join("trust.cbor")).unwrap());
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: peer.device_id(),
            user_id: peer.user_id(),
            device_label: peer.certificate().device_label.clone(),
            trusted_at_unix: 1,
        })
        .unwrap();
    trust
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_restarts_both_peers_and_repairs_only_missing_file_payload() {
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let alice_id = LocalIdentity::generate("alice").unwrap();
    let bob_id = LocalIdentity::generate("bob").unwrap();
    let alice_keys = EphemeralSecretStore::new();
    let bob_keys = EphemeralSecretStore::new();
    alice_keys.save_identity(&alice_id).unwrap();
    bob_keys.save_identity(&bob_id).unwrap();
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    let mut sender_config = config(alice.path());
    sender_config.stream_io_fault_hooks.read_delay_ms = 25;
    let sender = start_core_with_config(alice_id, alice_trust.clone(), sender_config)
        .await
        .unwrap();
    let receiver = start_core_with_config(bob_id, bob_trust.clone(), config(bob.path()))
        .await
        .unwrap();

    let payload = (0..16 * 1024 * 1024)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    let source_path = alice.path().join("payload.bin");
    std::fs::write(&source_path, &payload).unwrap();
    let sent = sender
        .send(
            1,
            CoreCommand::SendFile {
                ticket: receiver.snapshot().connection_ticket,
                source_path,
            },
        )
        .await;
    assert!(sent.accepted, "{sent:?}");
    let offered = until("offer", || {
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
    assert!(
        receiver
            .send(
                1,
                CoreCommand::RespondToTransferOffer {
                    local_id: offered,
                    accept: true,
                }
            )
            .await
            .accepted
    );
    until("checkpoint", || {
        assert!(
            receiver.snapshot().terminal_transfers.is_empty(),
            "receiver terminal: {:?}; sender terminal: {:?}",
            receiver.snapshot().terminal_transfers,
            sender.snapshot().terminal_transfers
        );
        receiver
            .snapshot()
            .active_transfers
            .get(&offered)
            .filter(|v| v.bytes_transferred >= 5 * 1024 * 1024)
            .map(|_| ())
    })
    .await;
    sender.shutdown().await;
    let sender_runtime = Arc::downgrade(&sender.shared_for_test());
    drop(sender);
    until("sender exit", || {
        sender_runtime.upgrade().is_none().then_some(())
    })
    .await;
    until("receiver terminal", || {
        receiver
            .snapshot()
            .terminal_transfers
            .back()
            .filter(|record| record.view.local_id == offered)
            .cloned()
    })
    .await;
    let runtime = receiver.shared_for_test();
    let claims = runtime.retained_resumes.lock().await;
    let record = claims
        .values()
        .next()
        .expect("live retained checkpoint")
        .record
        .clone();
    assert!(record.checkpointed_prefix >= 4 * 1024 * 1024);
    assert!(record.checkpointed_prefix < payload.len() as u64);
    let id = record.commitment.id;
    drop(claims);
    let receiver_runtime = Arc::downgrade(&runtime);
    drop(runtime);
    receiver.shutdown().await;
    drop(receiver);
    until("receiver exit", || {
        receiver_runtime.upgrade().is_none().then_some(())
    })
    .await;

    let sender = start_core_with_config(
        alice_keys.load_identity().unwrap().unwrap(),
        Arc::new(FileTrustStore::open(alice.path().join("trust.cbor")).unwrap()),
        config(alice.path()),
    )
    .await
    .unwrap();
    let receiver = start_core_with_config(
        bob_keys.load_identity().unwrap().unwrap(),
        Arc::new(FileTrustStore::open(bob.path().join("trust.cbor")).unwrap()),
        config(bob.path()),
    )
    .await
    .unwrap();
    assert_eq!(receiver.retained_resume_count().await, 1);
    let state = sender
        .retry_file(&receiver.snapshot().connection_ticket, id)
        .await
        .unwrap();
    assert!(
        matches!(state, TransferState::Completed { .. }),
        "{state:?}"
    );
    assert_eq!(
        std::fs::read(bob.path().join("receive/payload.bin")).unwrap(),
        payload
    );
    let terminal = until("retry terminal", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert_eq!(
        terminal.view.resume_payload_bytes,
        Some(payload.len() as u64 - record.checkpointed_prefix),
    );
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    sender.shutdown().await;
    receiver.shutdown().await;
}
