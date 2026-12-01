//! Resume on an isolated offline LAN with egress monitoring (acceptance:
//! `INV-NET-01`/`INV-NET-02`, sovereignty).
//!
//! Run alone inside an unprivileged network namespace that has only `lo`
//! and a private-range dummy interface and no route elsewhere:
//!
//! ```text
//! unshare -rn sh -c 'ip link set lo up && ip link add dummy0 type dummy &&
//!   ip addr add 10.77.0.1/24 dev dummy0 && ip link set dummy0 up &&
//!   <test binary> --ignored --exact resume_offline_lan_test::<name>'
//! ```
//!
//! The test refuses to pass when a default route exists, so it cannot be
//! mistaken for offline evidence on a connected host.

use std::sync::atomic::Ordering;
use std::time::Duration;

use dropsite_transport::{ConnectionTicket, EgressMonitor};

use crate::TransferState;
use crate::resume_integration_test::{LAN_ONLY, interrupt};

/// A usable default route: destination 0/0 without `RTF_REJECT` (0x0200).
/// A fresh namespace keeps IPv6 `::/0` reject routes on `lo`; those deliver
/// nothing and are not connectivity.
pub(crate) fn default_route_present() -> bool {
    const RTF_REJECT: u32 = 0x0200;
    let usable = |flags: Option<&str>| {
        flags
            .and_then(|flags| u32::from_str_radix(flags, 16).ok())
            .is_some_and(|flags| flags & RTF_REJECT == 0)
    };
    let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    v4.lines().skip(1).any(|line| {
        let cols = line.split_whitespace().collect::<Vec<_>>();
        cols.get(1) == Some(&"00000000")
            && cols.get(7) == Some(&"00000000")
            && usable(cols.get(3).copied())
    }) || v6.lines().any(|line| {
        let cols = line.split_whitespace().collect::<Vec<_>>();
        cols.get(1) == Some(&"00") && usable(cols.get(8).copied())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "environment: offline network namespace"]
async fn offline_lan_interrupt_restart_and_retry_has_no_external_egress() {
    assert!(!default_route_present(), "host is not isolated");
    LAN_ONLY.store(true, Ordering::SeqCst);
    let monitor = EgressMonitor::start(Duration::from_millis(10));

    let interrupted = interrupt(false).await;
    let (sender, receiver) = interrupted.restart().await;
    let ticket = receiver.snapshot().connection_ticket;
    let addrs = ConnectionTicket::decode_string(&ticket)
        .unwrap()
        .direct_addrs;
    assert!(!addrs.is_empty());
    assert!(
        addrs.iter().all(|addr| !addr.ip().is_loopback()),
        "LAN-only peers must not use loopback: {addrs:?}"
    );
    eprintln!("receiver ticket addrs: {addrs:?}");
    let state = sender
        .retry_file(&ticket, interrupted.record.commitment.id)
        .await
        .unwrap();
    assert!(
        matches!(state, TransferState::Completed { .. }),
        "{state:?}"
    );
    assert_eq!(
        std::fs::read(interrupted.bob.path().join("receive/payload.bin")).unwrap(),
        interrupted.payload
    );
    sender.shutdown().await;
    receiver.shutdown().await;

    let observation = monitor.finish().await.unwrap();
    eprintln!("egress: {observation:?}");
    assert!(observation.is_verified_clean(), "{observation:?}");
}

/// A Core with mDNS discovery must release its runtime after `shutdown()`.
/// Before the discovery task had a stop signal, two strong references
/// remained after 60 s (found while gathering this offline evidence). Run in
/// the namespace so the probe's mDNS traffic stays off the host LAN.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "environment: offline network namespace"]
async fn mdns_core_releases_runtime_after_shutdown() {
    assert!(!default_route_present(), "host is not isolated");
    use dropsite_identity::{FileTrustStore, LocalIdentity};
    let profile = tempfile::tempdir().unwrap();
    LAN_ONLY.store(true, Ordering::SeqCst);
    let core = crate::start_core_with_config(
        LocalIdentity::generate("probe").unwrap(),
        std::sync::Arc::new(FileTrustStore::ephemeral()),
        crate::resume_integration_test::config(profile.path()),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let runtime = std::sync::Arc::downgrade(&core.shared_for_test());
    core.shutdown().await;
    drop(core);
    let started = std::time::Instant::now();
    while runtime.upgrade().is_some() && started.elapsed() < Duration::from_secs(60) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    eprintln!(
        "released={} after_ms={} strong_refs={}",
        runtime.upgrade().is_none(),
        started.elapsed().as_millis(),
        runtime.strong_count()
    );
    assert!(runtime.upgrade().is_none());
}
