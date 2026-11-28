use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use dropsite_core::wire::{
    HandshakePolicy, read_cbor_frame, run_identity_handshake_with_policy, write_cbor_frame,
    write_stream_kind,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, FreeSpaceProvider, StreamIoFaultHooks,
    TransferBudgetConfig, TransferError, TransferState, start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, ErrorCode, FolderMessage, FolderOffer, HandshakeRole,
    MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V2, STREAM_KIND_FOLDER_CONTROL, TransferId,
};
use dropsite_transfers::{STAGING_COORD_LOCK_NAME, STAGING_DIR_NAME};
use dropsite_transport::{ConnectionTicket, InterfacePolicy, IrohEndpoint, LanTransportConfig};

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

struct BarrierFreeSpace {
    available: u64,
    calls: AtomicUsize,
    state: Mutex<(bool, bool)>,
    cv: Condvar,
}

impl BarrierFreeSpace {
    fn new(available: u64) -> Self {
        Self {
            available,
            calls: AtomicUsize::new(0),
            state: Mutex::new((false, false)),
            cv: Condvar::new(),
        }
    }
    fn wait_entered(&self, timeout: Duration) -> bool {
        let g = self.state.lock().unwrap();
        let (g, _) = self.cv.wait_timeout_while(g, timeout, |s| !s.0).unwrap();
        g.0
    }
    fn release(&self) {
        let mut g = self.state.lock().unwrap();
        g.1 = true;
        self.cv.notify_all();
    }
}

impl FreeSpaceProvider for BarrierFreeSpace {
    fn available_bytes(&self, _path: &Path) -> Result<u64, TransferError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
            let mut g = self.state.lock().unwrap();
            g.0 = true;
            self.cv.notify_all();
            let (_g, _) = self
                .cv
                .wait_timeout_while(g, Duration::from_secs(5), |s| !s.1)
                .unwrap();
        }
        Ok(self.available)
    }
}

#[tokio::test]
async fn test_folder_noncanonical_cbor_rejected_and_activation_revocation_race_blocked() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("hard-a").unwrap();
    let dev_a = id_a.device_id();
    let id_b = LocalIdentity::generate("hard-b").unwrap();
    let (ta, tb) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &ta, &id_b, &tb);

    let barrier = Arc::new(BarrierFreeSpace::new(100_000_000));
    let core_b = start_core_with_config(
        id_b,
        tb,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            free_space: Some(barrier.clone()),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut ev_b = core_b.subscribe();
    let ticket = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket).await.unwrap();
    run_identity_handshake_with_policy(
        &conn,
        ep.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        HandshakePolicy::v2(true),
    )
    .await
    .unwrap();

    // 1. Non-canonical CBOR (indefinite-length map `0xBF 0xFF`) on `STREAM_KIND_FOLDER_CONTROL` -> ProtocolViolation!
    let (mut s_nc, mut r_nc) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s_nc, STREAM_KIND_FOLDER_CONTROL)
        .await
        .unwrap();
    let raw_noncanonical = [0xBFu8, 0xFF];
    s_nc.write_all(&(raw_noncanonical.len() as u32).to_be_bytes())
        .await
        .unwrap();
    s_nc.write_all(&raw_noncanonical).await.unwrap();
    let rep_nc: FolderMessage = read_cbor_frame(&mut r_nc, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(matches!(rep_nc, FolderMessage::Error(e) if e.code == ErrorCode::ProtocolViolation));

    // 2. Trust revocation during post-consent free-space query MUST prevent FolderAccept!
    let (mut s_rev, mut r_rev) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s_rev, STREAM_KIND_FOLDER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s_rev,
        &FolderMessage::Offer(FolderOffer {
            version: PROTOCOL_VERSION_V2,
            transfer_id: TransferId([0x99; 16]),
            root_name: "rev_race".into(),
            file_count: 1,
            dir_count: 0,
            total_bytes: 1024,
            manifest_bytes: 64,
            manifest_hash: [0x22; 32],
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();
    let lid = wait_offer_id(&mut ev_b).await;
    assert!(
        core_b
            .send(
                1,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let entered = tokio::task::spawn_blocking({
        let b = barrier.clone();
        move || b.wait_entered(Duration::from_secs(3))
    })
    .await
    .unwrap();
    assert!(entered);

    assert!(
        core_b
            .send(2, CoreCommand::RevokeTrust { device_id: dev_a })
            .await
            .accepted
    );
    barrier.release();
    let reply: FolderMessage = read_cbor_frame(&mut r_rev, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(
        !matches!(reply, FolderMessage::Accept(_)),
        "revoked peer must never receive FolderAccept, got {reply:?}"
    );

    ep.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_folder_source_mutation_detected_aborts_and_cleans_receiver_staging() {
    let src_root = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let folder = src_root.path().join("mutable_dir");
    fs::create_dir_all(&folder).unwrap();
    let f1 = folder.join("a_slow.bin");
    let f2 = folder.join("b_mutated.txt");
    fs::write(&f1, vec![0x11u8; 512 * 1024]).unwrap();
    fs::write(&f2, b"original-content").unwrap();

    let id_a = LocalIdentity::generate("mut-sender").unwrap();
    let id_b = LocalIdentity::generate("mut-receiver").unwrap();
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
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            stream_io_fault_hooks: StreamIoFaultHooks {
                read_delay_ms: 40,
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
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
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
    let lid_b = wait_offer_id(&mut ev_b).await;
    // Mutate `b_mutated.txt` AFTER sender scanned the tree and sent FolderOffer, BEFORE acceptance!
    fs::write(&f2, b"tampered-after-scan-content!").unwrap();
    assert!(
        core_b
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid_b,
                    accept: true
                }
            )
            .await
            .accepted
    );

    let term_a = wait_terminal(&mut ev_a).await;
    let term_b = wait_terminal(&mut ev_b).await;
    assert!(
        matches!(term_a, TransferState::Cancelled { ref reason } if reason.contains("SourceMutated")),
        "got {term_a:?}"
    );
    assert!(
        matches!(
            term_b,
            TransferState::Cancelled { .. } | TransferState::Failed { .. }
        ),
        "got {term_b:?}"
    );
    assert!(!recv_dir.path().join("mutable_dir").exists());
    let stg = recv_dir.path().join(STAGING_DIR_NAME);
    if stg.exists() {
        assert_eq!(
            fs::read_dir(&stg)
                .unwrap()
                .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
                .count(),
            0
        );
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_a.shutdown().await;
    core_b.shutdown().await;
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
    .expect("offer timeout")
}

async fn wait_terminal(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> TransferState {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(CoreEvent::TransferTerminal { state, .. }) = rx.recv().await {
                return state;
            }
        }
    })
    .await
    .expect("terminal timeout")
}
