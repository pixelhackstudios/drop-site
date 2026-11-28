use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, TransferBudgetConfig, TransferState,
    start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_transfers::{
    ConfinedReceiveRoot, FinalizeFaultHooks, FinalizeOutcome, ResourceBudgetManager,
    STAGING_COORD_LOCK_NAME, STAGING_DIR_NAME, finalize_transfer_durable_with_hooks,
    stream_blake3_file,
};
use dropsite_transport::{EgressMonitor, EgressObservation, InterfacePolicy, LanTransportConfig};

fn loopback_cfg() -> LanTransportConfig {
    LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    }
}

fn trust_pair(a: &LocalIdentity, ta: &FileTrustStore, b: &LocalIdentity, tb: &FileTrustStore) {
    ta.trust_device(TrustedDeviceRecord {
        device_id: b.device_id(),
        user_id: b.user_id(),
        device_label: b.certificate().device_label.clone(),
        trusted_at_unix: 1,
    })
    .unwrap();
    tb.trust_device(TrustedDeviceRecord {
        device_id: a.device_id(),
        user_id: a.user_id(),
        device_label: a.certificate().device_label.clone(),
        trusted_at_unix: 1,
    })
    .unwrap();
}

#[tokio::test]
async fn test_e2e_single_file_transfers_zero_small_multi_mib_collision_and_egress() {
    let monitor = EgressMonitor::start(Duration::from_millis(20));
    let src_dir = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();

    let id_a = LocalIdentity::generate("alice").unwrap();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let (trust_a, trust_b) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &trust_a, &id_b, &trust_b);

    let cfg_a = CoreConfig {
        transport: loopback_cfg(),
        transfer_budgets: TransferBudgetConfig {
            min_free_space_bytes: 1024,
            ..Default::default()
        },
        ..CoreConfig::default()
    };
    let cfg_b = CoreConfig {
        receive_dir: Some(recv_dir.path().to_path_buf()),
        ..cfg_a.clone()
    };
    let core_a = start_core_with_config(id_a, trust_a, cfg_a).await.unwrap();
    let core_b = start_core_with_config(id_b, trust_b, cfg_b).await.unwrap();
    // Fresh receive_dir MUST remain completely untouched prior to explicit consent.
    assert_eq!(std::fs::read_dir(recv_dir.path()).unwrap().count(), 0);

    let ticket_b = core_b.snapshot().connection_ticket;
    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());

    // Transfer 0-byte, 1-byte, and 4 MiB + 13 byte files, then re-send 4 MiB under same name for collision.
    let sizes = [
        ("empty.bin", 0usize, "empty.bin"),
        ("one.bin", 1usize, "one.bin"),
        ("payload.bin", 4 * 1024 * 1024 + 13, "payload.bin"),
        ("payload.bin", 128 * 1024, "payload (1).bin"),
    ];
    let mut saw_progress = false;
    let mut cmd_id = 1u64;
    let mut expected_payloads = Vec::new();

    for (idx, (src_name, len, expected_final)) in sizes.into_iter().enumerate() {
        let p_dir = src_dir.path().join(format!("case_{idx}"));
        std::fs::create_dir_all(&p_dir).unwrap();
        let src_path = p_dir.join(src_name);
        let bytes: Vec<u8> = (0..len)
            .map(|i| ((i * 29 + idx * 7) & 0xFF) as u8)
            .collect();
        std::fs::write(&src_path, &bytes).unwrap();
        expected_payloads.push((expected_final.to_string(), bytes));

        let res = core_a
            .send(
                cmd_id,
                CoreCommand::SendFile {
                    ticket: ticket_b.clone(),
                    source_path: src_path,
                },
            )
            .await;
        cmd_id += 1;
        assert!(res.accepted, "SendFile rejected: {}", res.message);

        let lid_b = wait_offer_id(&mut ev_b).await;
        assert!(
            core_b
                .send(
                    cmd_id,
                    CoreCommand::RespondToTransferOffer {
                        local_id: lid_b,
                        accept: true
                    }
                )
                .await
                .accepted
        );
        cmd_id += 1;

        let (term_a, prog_a) = wait_terminal_and_progress(&mut ev_a).await;
        let (term_b, prog_b) = wait_terminal_and_progress(&mut ev_b).await;
        if prog_a || prog_b {
            saw_progress = true;
        }
        let expected_dur = if cfg!(windows) {
            dropsite_core::DurabilityLevel::FileFlushedDirectorySyncUnavailable
        } else {
            dropsite_core::DurabilityLevel::FullDirectoryAndFileSync
        };
        assert!(
            matches!(term_a, TransferState::Completed { durability, .. } if durability == expected_dur),
            "sender terminal: {term_a:?}"
        );
        assert_eq!(
            term_b,
            TransferState::Completed {
                final_name: expected_final.into(),
                durability: expected_dur
            }
        );
    }

    assert!(
        saw_progress,
        "expected coalesced TransferProgress events for 4 MiB transfer"
    );
    for (name, expected) in expected_payloads {
        let got = std::fs::read(recv_dir.path().join(&name)).unwrap();
        assert_eq!(got, expected, "payload mismatch for {name}");
    }

    // Staging directory must contain zero leftover per-transfer directories and all budgets zeroed.
    let staging = recv_dir.path().join(STAGING_DIR_NAME);
    assert_eq!(
        std::fs::read_dir(&staging)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
            .count(),
        0
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());

    core_a.shutdown().await;
    core_b.shutdown().await;

    let obs = monitor.finish().await.unwrap();
    match &obs {
        EgressObservation::LinuxSocketSnapshot {
            samples_taken,
            external_remotes,
        } => {
            assert!(*samples_taken >= 1);
            assert!(
                external_remotes.is_empty(),
                "unexpected external egress: {external_remotes:?}"
            );
        }
        EgressObservation::Unsupported { platform, reason } => {
            eprintln!("UNVERIFIED egress check on {platform}: {reason}");
        }
    }
}

#[tokio::test]
async fn test_startup_crash_recovery_completes_finalized_file_on_restart() {
    let recv_dir = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(recv_dir.path()).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let tid = "1234567890abcdef1234567890abcdef";
    let data = b"interrupted-after-rename-payload";
    let mut staged = root
        .create_staged_transfer(
            tid,
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    staged.payload_file.write_all(data).unwrap();
    let mut tmp_hash = tempfile::tempfile().unwrap();
    tmp_hash.write_all(data).unwrap();
    let (_, hash) = stream_blake3_file(&mut tmp_hash).unwrap();
    let out = finalize_transfer_durable_with_hooks(
        &root,
        staged,
        "recovered.bin",
        data.len() as u64,
        hash,
        &AtomicBool::new(false),
        FinalizeFaultHooks {
            simulate_crash_after_rename: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(
        out,
        FinalizeOutcome::FinalizedDurabilityUncertain { .. }
    ));
    assert!(recv_dir.path().join(STAGING_DIR_NAME).join(tid).exists());
    drop(root);

    // Restarting dropsite-core with receive_dir MUST automatically verify and clean up staging!
    let core = start_core_with_config(
        LocalIdentity::generate("restarted").unwrap(),
        Arc::new(FileTrustStore::ephemeral()),
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();

    assert!(!recv_dir.path().join(STAGING_DIR_NAME).join(tid).exists());
    assert_eq!(
        std::fs::read(recv_dir.path().join("recovered.bin")).unwrap(),
        data
    );
    core.shutdown().await;
}

async fn wait_offer_id(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> u64 {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(CoreEvent::TransferOfferReceived { local_id, .. }) = rx.recv().await {
                return local_id;
            }
        }
    })
    .await
    .expect("timed out waiting for TransferOfferReceived")
}

async fn wait_terminal_and_progress(
    rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>,
) -> (TransferState, bool) {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut saw_prog = false;
        loop {
            match rx.recv().await {
                Ok(CoreEvent::TransferProgress { .. }) => saw_prog = true,
                Ok(CoreEvent::TransferTerminal { state, .. }) => return (state, saw_prog),
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for TransferTerminal")
}
