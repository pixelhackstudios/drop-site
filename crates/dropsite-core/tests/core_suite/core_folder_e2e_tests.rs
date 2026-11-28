use std::fs;
use std::sync::Arc;
use std::time::Duration;

use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, DurabilityLevel, FinalizeFaultHooks,
    RecoveryOutcome, TransferBudgetConfig, TransferKind, TransferState, start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_transfers::{STAGING_COORD_LOCK_NAME, STAGING_DIR_NAME};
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
async fn test_e2e_folder_transfers_empty_nested_large_unicode_collision_and_egress() {
    let monitor = EgressMonitor::start(Duration::from_millis(20));
    let src_root = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();

    let id_a = LocalIdentity::generate("folder-alice").unwrap();
    let id_b = LocalIdentity::generate("folder-bob").unwrap();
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
    // Progress coalesces every 50 ms. Throttle source reads (10 ms per 256 KiB
    // slab) so the 3 MiB stream spans several intervals on any runner instead
    // of depending on host throughput.
    let mut cfg_a = cfg_a;
    cfg_a.stream_io_fault_hooks.read_delay_ms = 10;
    let core_a = start_core_with_config(id_a, trust_a, cfg_a).await.unwrap();
    let core_b = start_core_with_config(id_b, trust_b, cfg_b).await.unwrap();
    assert_eq!(fs::read_dir(recv_dir.path()).unwrap().count(), 0);

    let ticket_b = core_b.snapshot().connection_ticket;
    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
    let expected_dur = if cfg!(windows) {
        DurabilityLevel::FileFlushedDirectorySyncUnavailable
    } else {
        DurabilityLevel::FullDirectoryAndFileSync
    };

    // Case 1: Completely empty folder.
    let empty_dir = src_root.path().join("empty_folder");
    fs::create_dir_all(&empty_dir).unwrap();
    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFolder {
                    ticket: ticket_b.clone(),
                    source_path: empty_dir
                }
            )
            .await
            .accepted
    );
    let (lid1, kind1, fc1, dc1) = wait_offer(&mut ev_b).await;
    assert_eq!((kind1, fc1, dc1), (TransferKind::Folder, Some(0), Some(0)));
    assert!(
        core_b
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid1,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let (term_a1, _) = wait_terminal_and_progress(&mut ev_a).await;
    let (term_b1, _) = wait_terminal_and_progress(&mut ev_b).await;
    assert!(
        matches!(term_a1, TransferState::Completed { durability, .. } if durability == expected_dur)
    );
    assert_eq!(
        term_b1,
        TransferState::Completed {
            final_name: "empty_folder".into(),
            durability: expected_dur
        }
    );
    assert!(recv_dir.path().join("empty_folder").is_dir());

    // Case 2: Nested empty dirs + Unicode file + 0-byte + small + 3 MiB large file (Bao outboard).
    let proj_dir = src_root.path().join("project");
    fs::create_dir_all(proj_dir.join("docs/empty_sub")).unwrap();
    fs::create_dir_all(proj_dir.join("assets/deep/nested")).unwrap();
    let large_payload: Vec<u8> = (0..(3 * 1024 * 1024 + 19))
        .map(|i| ((i * 31 + 5) & 0xFF) as u8)
        .collect();
    fs::write(proj_dir.join("zero.bin"), b"").unwrap();
    fs::write(proj_dir.join("docs/caf\u{00E9}.txt"), b"unicode-content").unwrap();
    fs::write(
        proj_dir.join("assets/deep/nested/large.bin"),
        &large_payload,
    )
    .unwrap();

    assert!(
        core_a
            .send(
                3,
                CoreCommand::SendFolder {
                    ticket: ticket_b.clone(),
                    source_path: proj_dir
                }
            )
            .await
            .accepted
    );
    let (lid2, kind2, fc2, dc2) = wait_offer(&mut ev_b).await;
    assert_eq!((kind2, fc2, dc2), (TransferKind::Folder, Some(3), Some(5)));
    assert!(
        core_b
            .send(
                4,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid2,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let (term_a2, prog_a2) = wait_terminal_and_progress(&mut ev_a).await;
    let (term_b2, prog_b2) = wait_terminal_and_progress(&mut ev_b).await;
    assert!(
        prog_a2 || prog_b2,
        "expected coalesced TransferProgress events for 3 MiB folder"
    );
    assert!(
        matches!(term_a2, TransferState::Completed { durability, .. } if durability == expected_dur)
    );
    assert_eq!(
        term_b2,
        TransferState::Completed {
            final_name: "project".into(),
            durability: expected_dur
        }
    );

    // Case 3: Collision — re-send a different folder also named `project` -> lands at `project (1)`.
    let proj_v2 = src_root.path().join("v2/project");
    fs::create_dir_all(&proj_v2).unwrap();
    fs::write(proj_v2.join("v2.txt"), b"second-version").unwrap();
    assert!(
        core_a
            .send(
                5,
                CoreCommand::SendFolder {
                    ticket: ticket_b,
                    source_path: proj_v2
                }
            )
            .await
            .accepted
    );
    let (lid3, kind3, fc3, dc3) = wait_offer(&mut ev_b).await;
    assert_eq!((kind3, fc3, dc3), (TransferKind::Folder, Some(1), Some(0)));
    assert!(
        core_b
            .send(
                6,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid3,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let (term_a3, _) = wait_terminal_and_progress(&mut ev_a).await;
    let (term_b3, _) = wait_terminal_and_progress(&mut ev_b).await;
    assert!(
        matches!(term_a3, TransferState::Completed { durability, .. } if durability == expected_dur)
    );
    assert_eq!(
        term_b3,
        TransferState::Completed {
            final_name: "project (1)".into(),
            durability: expected_dur
        }
    );

    // Verify all published trees byte-for-byte without clobbering.
    assert!(recv_dir.path().join("project/docs/empty_sub").is_dir());
    assert_eq!(
        fs::read(recv_dir.path().join("project/zero.bin")).unwrap(),
        b""
    );
    assert_eq!(
        fs::read(recv_dir.path().join("project/docs/caf\u{00E9}.txt")).unwrap(),
        b"unicode-content"
    );
    assert_eq!(
        fs::read(recv_dir.path().join("project/assets/deep/nested/large.bin")).unwrap(),
        large_payload
    );
    assert_eq!(
        fs::read(recv_dir.path().join("project (1)/v2.txt")).unwrap(),
        b"second-version"
    );

    let staging = recv_dir.path().join(STAGING_DIR_NAME);
    assert_eq!(
        fs::read_dir(&staging)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
            .count(),
        0,
        "expected zero staging leftovers after folder transfers"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());

    core_a.shutdown().await;
    core_b.shutdown().await;

    let obs = monitor.finish().await.unwrap();
    if let EgressObservation::LinuxSocketSnapshot {
        samples_taken,
        external_remotes,
    } = obs
    {
        assert!(samples_taken >= 1);
        assert!(
            external_remotes.is_empty(),
            "unexpected external egress: {external_remotes:?}"
        );
    }
}

#[tokio::test]
async fn test_startup_crash_recovery_completes_finalized_folder_on_restart() {
    let src_root = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let folder = src_root.path().join("crash_rec_dir");
    fs::create_dir_all(folder.join("sub")).unwrap();
    fs::write(
        folder.join("sub/data.bin"),
        b"durable-folder-recovery-payload",
    )
    .unwrap();

    let id_a = LocalIdentity::generate("rec-sender").unwrap();
    let id_b = LocalIdentity::generate("rec-receiver").unwrap();
    let (ta, tb) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &ta, &id_b, &tb);

    let core_a = start_core_with_config(
        id_a,
        ta,
        CoreConfig {
            transport: loopback_cfg(),
            finalize_ack_timeout: Duration::from_secs(2),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let core_b = start_core_with_config(
        id_b,
        tb,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            finalize_fault_hooks: FinalizeFaultHooks {
                simulate_crash_after_rename: true,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();

    let mut ev_a = core_a.subscribe();
    let mut ev_b = core_b.subscribe();
    let ticket_b = core_b.snapshot().connection_ticket;

    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFolder {
                    ticket: ticket_b,
                    source_path: folder
                }
            )
            .await
            .accepted
    );
    let (lid, _, _, _) = wait_offer(&mut ev_b).await;
    assert!(
        core_b
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid,
                    accept: true
                }
            )
            .await
            .accepted
    );

    let (term_b, _) = wait_terminal_and_progress(&mut ev_b).await;
    let (term_a, _) = wait_terminal_and_progress(&mut ev_a).await;
    assert!(
        matches!(term_b, TransferState::FinalizedDurabilityUncertain { ref final_name, .. } if final_name == "crash_rec_dir"),
        "got {term_b:?}"
    );
    assert!(
        matches!(term_a, TransferState::CompletionUncertain { .. }),
        "got {term_a:?}"
    );
    core_a.shutdown().await;
    core_b.shutdown().await;

    // Restarting Core on `recv_dir` MUST recover the published folder and clean staging!
    let restarted = start_core_with_config(
        LocalIdentity::generate("rec-restarted").unwrap(),
        Arc::new(FileTrustStore::ephemeral()),
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let snap = restarted.snapshot();
    assert!(
        snap.startup_recovery_errors.is_empty(),
        "errors: {:?}",
        snap.startup_recovery_errors
    );
    assert_eq!(snap.startup_recovery_outcomes.len(), 1);
    assert!(matches!(
        &snap.startup_recovery_outcomes[0].outcome,
        RecoveryOutcome::RecoveredCompleted { final_name }
            | RecoveryOutcome::RecoveredIdentityUncertain { final_name, .. }
            if final_name == "crash_rec_dir"
    ));
    assert_eq!(
        fs::read(recv_dir.path().join("crash_rec_dir/sub/data.bin")).unwrap(),
        b"durable-folder-recovery-payload"
    );
    let staging = recv_dir.path().join(STAGING_DIR_NAME);
    assert_eq!(
        fs::read_dir(&staging)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
            .count(),
        0
    );
    restarted.shutdown().await;
}

async fn wait_offer(
    rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>,
) -> (u64, TransferKind, Option<u64>, Option<u64>) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(CoreEvent::TransferOfferReceived {
                local_id,
                kind,
                file_count,
                dir_count,
                ..
            }) = rx.recv().await
            {
                return (local_id, kind, file_count, dir_count);
            }
        }
    })
    .await
    .expect("timed out waiting for TransferOfferReceived")
}

async fn wait_terminal_and_progress(
    rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>,
) -> (TransferState, bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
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
