use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use dropsite_core::wire::{
    read_cbor_frame, run_identity_handshake_with_caps, write_cbor_frame, write_stream_kind,
};
use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, FreeSpaceProvider, TransferBudgetConfig,
    TransferError, TransferState, start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, HandshakeRole, MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V1,
    STREAM_KIND_TRANSFER_CONTROL, TransferId, TransferMessage, TransferOffer,
};
use dropsite_transport::{ConnectionTicket, InterfacePolicy, IrohEndpoint, LanTransportConfig};

fn loopback_cfg() -> LanTransportConfig {
    LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    }
}

pub(super) struct BarrierFreeSpaceProvider {
    available: u64,
    calls: AtomicUsize,
    state: Mutex<(bool, bool)>, // (entered_second_call, released)
    cv: Condvar,
}

impl BarrierFreeSpaceProvider {
    pub(super) fn new(available: u64) -> Self {
        Self {
            available,
            calls: AtomicUsize::new(0),
            state: Mutex::new((false, false)),
            cv: Condvar::new(),
        }
    }

    pub(super) fn wait_entered(&self, timeout: Duration) -> bool {
        let guard = self.state.lock().unwrap();
        let (guard, _) = self
            .cv
            .wait_timeout_while(guard, timeout, |st| !st.0)
            .unwrap();
        guard.0
    }

    pub(super) fn release(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.1 = true;
        self.cv.notify_all();
    }
}

impl FreeSpaceProvider for BarrierFreeSpaceProvider {
    fn available_bytes(&self, _path: &Path) -> Result<u64, TransferError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 2 {
            let mut guard = self.state.lock().unwrap();
            guard.0 = true;
            self.cv.notify_all();
            let (_guard, _) = self
                .cv
                .wait_timeout_while(guard, Duration::from_secs(5), |st| !st.1)
                .unwrap();
        }
        Ok(self.available)
    }
}

#[tokio::test]
async fn test_p1_06_outbound_to_locally_untrusted_peer_terminates_without_deadlock() {
    let src_dir = tempfile::tempdir().unwrap();
    let f = src_dir.path().join("doc.txt");
    std::fs::write(&f, b"hello").unwrap();

    // Alice does NOT trust Bob (locally untrusted), triggering attach_outbound_wire_if_trusted Err(NotTrusted).
    let core_b = start_core_with_config(
        LocalIdentity::generate("bob").unwrap(),
        Arc::new(FileTrustStore::ephemeral()),
        CoreConfig {
            transport: loopback_cfg(),
            advertise_single_file_transfer: true,
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let core_a = start_core_with_config(
        LocalIdentity::generate("alice").unwrap(),
        Arc::new(FileTrustStore::ephemeral()),
        CoreConfig {
            transport: loopback_cfg(),
            advertise_single_file_transfer: true,
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let mut ev_a = core_a.subscribe();
    let ticket_b = core_b.snapshot().connection_ticket;

    let res = core_a
        .send(
            1,
            CoreCommand::SendFile {
                ticket: ticket_b,
                source_path: f,
            },
        )
        .await;
    assert!(res.accepted);

    // Must NOT self-deadlock on transfer_registry mutex inside finalize_transfer_record!
    let term = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(CoreEvent::TransferTerminal { state, .. }) = ev_a.recv().await {
                return state;
            }
        }
    })
    .await
    .expect("P1-06 self-deadlock: outbound untrusted transfer never finalized");
    assert!(matches!(term, TransferState::Failed { .. }), "got {term:?}");

    // Registry MUST remain immediately responsive (no permanently held mutex).
    let probe = tokio::time::timeout(
        Duration::from_millis(300),
        core_a.send(2, CoreCommand::CancelTransfer { local_id: 999 }),
    )
    .await
    .expect("P1-06 deadlock: transfer_registry lock remained wedged");
    assert!(!probe.accepted);

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(core_a.snapshot().active_transfers.is_empty());
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    core_a.shutdown().await;
    core_b.shutdown().await;
}

#[tokio::test]
async fn test_p1_07_revocation_during_activation_free_space_query_prevents_accept() {
    let recv_dir = tempfile::tempdir().unwrap();
    let id_a = LocalIdentity::generate("alice").unwrap();
    let dev_a = id_a.device_id();
    let id_b = LocalIdentity::generate("bob").unwrap();
    let trust_b = Arc::new(FileTrustStore::ephemeral());
    trust_b
        .trust_device(TrustedDeviceRecord {
            device_id: dev_a,
            user_id: id_a.user_id(),
            device_label: "alice".into(),
            trusted_at_unix: 1,
        })
        .unwrap();

    let barrier_fs = Arc::new(BarrierFreeSpaceProvider::new(10_000_000));
    let core_b = start_core_with_config(
        id_b,
        trust_b,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            advertise_single_file_transfer: true,
            free_space: Some(barrier_fs.clone()),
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
    let ticket_b = ConnectionTicket::decode_string(&core_b.snapshot().connection_ticket).unwrap();

    let ep = IrohEndpoint::bind(loopback_cfg()).await.unwrap();
    let conn = ep.connect_ticket(&ticket_b).await.unwrap();
    run_identity_handshake_with_caps(
        &conn,
        ep.local_principal(),
        &id_a,
        HandshakeRole::Initiator,
        true,
    )
    .await
    .unwrap();

    let (mut s, mut r) = conn.open_bi().await.unwrap();
    write_stream_kind(&mut s, STREAM_KIND_TRANSFER_CONTROL)
        .await
        .unwrap();
    write_cbor_frame(
        &mut s,
        &TransferMessage::Offer(TransferOffer {
            version: PROTOCOL_VERSION_V1,
            transfer_id: TransferId([0x88; 16]),
            file_name: "barrier.bin".into(),
            total_bytes: 4096,
            chunk_group_log: BAO_CHUNK_GROUP_LOG,
        }),
        MAX_CONTROL_FRAME_BYTES,
    )
    .await
    .unwrap();

    let lid = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(CoreEvent::TransferOfferReceived { local_id, .. }) = ev_b.recv().await {
                return local_id;
            }
        }
    })
    .await
    .unwrap();

    // Deliver explicit consent -> activation pauses inside BarrierFreeSpaceProvider (call #2).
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
        let b = barrier_fs.clone();
        move || b.wait_entered(Duration::from_secs(3))
    })
    .await
    .unwrap();
    assert!(entered, "activation did not enter free-space barrier");

    // Revoke Alice's trust WHILE activation is suspended in the free-space query!
    let rev = tokio::time::timeout(
        Duration::from_secs(1),
        core_b.send(2, CoreCommand::RevokeTrust { device_id: dev_a }),
    )
    .await
    .expect("RevokeTrust must not block on activation free-space query");
    assert!(rev.accepted);

    // Release the free-space query -> Bob MUST NOT send TransferAccept!
    barrier_fs.release();

    let reply: TransferMessage = read_cbor_frame(&mut r, MAX_CONTROL_FRAME_BYTES)
        .await
        .unwrap();
    assert!(
        !matches!(reply, TransferMessage::Accept(_)),
        "P1-07 race: revoked peer received TransferAccept after activation free-space query! got {reply:?}"
    );
    assert!(core_b.snapshot().active_transfers.is_empty());

    ep.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_b.shutdown().await;
}
