use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use dropsite_transport::{
    ConnectionTicket, DiscoveryEvent, EgressMonitor, EgressObservation, InterfacePolicy,
    IrohEndpoint, LanTransportConfig, TransportPrincipal,
};

#[test]
fn test_connection_ticket_roundtrip_and_validation() {
    let ticket = ConnectionTicket {
        version: 1,
        principal: TransportPrincipal([0x42; 32]),
        direct_addrs: vec!["127.0.0.1:4567".parse().unwrap()],
    };
    let encoded = ticket.encode_string().unwrap();
    assert!(encoded.starts_with("ds1:"));
    let decoded = ConnectionTicket::decode_string(&encoded).unwrap();
    assert_eq!(decoded, ticket);

    assert!(ConnectionTicket::decode_string("bad-prefix").is_err());
    assert!(ConnectionTicket::decode_string("ds1:!!!notbase64").is_err());
}

#[tokio::test]
async fn test_interface_policy_enforces_socket_binding_and_rejects_disallowed_addrs() {
    // 1. Address classification sanity (excludes WAN and CGNAT/Tailscale overlays).
    assert!(InterfacePolicy::LoopbackOnly.permits_addr("127.0.0.1".parse::<IpAddr>().unwrap()));
    assert!(!InterfacePolicy::LoopbackOnly.permits_addr("192.168.1.10".parse::<IpAddr>().unwrap()));
    assert!(InterfacePolicy::LanOnly.permits_addr("192.168.1.10".parse::<IpAddr>().unwrap()));
    assert!(InterfacePolicy::LanOnly.permits_addr("10.0.0.5".parse::<IpAddr>().unwrap()));
    assert!(InterfacePolicy::LanOnly.permits_addr("fe80::1".parse::<IpAddr>().unwrap()));
    assert!(!InterfacePolicy::LanOnly.permits_addr("100.64.0.1".parse::<IpAddr>().unwrap()));
    assert!(!InterfacePolicy::LanOnly.permits_addr("203.0.113.1".parse::<IpAddr>().unwrap()));
    assert!(!InterfacePolicy::LanOnly.permits_addr("2001:db8::1".parse::<IpAddr>().unwrap()));

    // 2. LoopbackOnly MUST bind strictly loopback OS sockets (never 0.0.0.0 or [::]).
    let lo_ep = IrohEndpoint::bind(LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    })
    .await
    .unwrap();
    let bound = lo_ep.bound_addrs();
    assert!(!bound.is_empty());
    for sa in &bound {
        assert!(
            sa.ip().is_loopback(),
            "LoopbackOnly endpoint bound non-loopback socket: {sa}"
        );
    }

    // 3. LoopbackOnly rejects outbound dial to non-loopback LAN addresses.
    let lan_ticket = ConnectionTicket {
        version: 1,
        principal: TransportPrincipal([0x11; 32]),
        direct_addrs: vec!["192.168.1.50:4433".parse().unwrap()],
    };
    assert!(lo_ep.connect_ticket(&lan_ticket).await.is_err());
    lo_ep.close().await;

    // 4. Explicit bind_addrs violating InterfacePolicy MUST fail before socket bind.
    let bad_bind_wan = IrohEndpoint::bind(LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LanOnly,
        bind_addrs: vec!["203.0.113.1:0".parse::<SocketAddr>().unwrap()],
        ..Default::default()
    })
    .await;
    assert!(bad_bind_wan.is_err());

    let bad_bind_cgnat = IrohEndpoint::bind(LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LanOnly,
        bind_addrs: vec!["100.64.0.1:0".parse::<SocketAddr>().unwrap()],
        ..Default::default()
    })
    .await;
    assert!(bad_bind_cgnat.is_err());

    // 5. LanOnly rejects outbound dial to WAN / Tailscale CGNAT tickets.
    let lan_ep = IrohEndpoint::bind(LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LanOnly,
        bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        ..Default::default()
    })
    .await
    .unwrap();
    let wan_ticket = ConnectionTicket {
        version: 1,
        principal: TransportPrincipal([0x22; 32]),
        direct_addrs: vec![
            "203.0.113.1:4433".parse().unwrap(),
            "100.64.0.1:4433".parse().unwrap(),
        ],
    };
    assert!(lan_ep.connect_ticket(&wan_ticket).await.is_err());
    lan_ep.close().await;
}

#[tokio::test]
async fn test_iroh_lan_connect_key_export_and_egress() {
    let monitor = EgressMonitor::start(Duration::from_millis(20));
    let cfg = LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    };
    let ep_a = IrohEndpoint::bind(cfg.clone()).await.unwrap();
    let ep_b = IrohEndpoint::bind(cfg).await.unwrap();

    let ticket_b = ep_b.connection_ticket().unwrap();
    let encoded = ticket_b.encode_string().unwrap();
    let parsed = ConnectionTicket::decode_string(&encoded).unwrap();

    let (ca, cb) = tokio::join!(ep_a.connect_ticket(&parsed), async {
        ep_b.accept().await.expect("incoming")
    });
    let (ca, cb) = (ca.unwrap(), cb.unwrap());
    assert_eq!(ca.remote_principal(), ep_b.local_principal());
    assert_eq!(cb.remote_principal(), ep_a.local_principal());

    let k1 = ca.export_keying_material(b"dropsite-test", b"ctx").unwrap();
    let k2 = cb.export_keying_material(b"dropsite-test", b"ctx").unwrap();
    assert_eq!(k1, k2);

    ep_a.close().await;
    ep_b.close().await;

    let obs = monitor.finish().await.unwrap();
    match &obs {
        EgressObservation::LinuxSocketSnapshot {
            samples_taken,
            external_remotes,
        } => {
            assert!(*samples_taken >= 1);
            assert!(
                external_remotes.is_empty(),
                "external remotes: {external_remotes:?}"
            );
        }
        EgressObservation::Unsupported { .. } => {
            assert!(!obs.is_verified_clean());
        }
    }
}

/// Separate automated mDNS discovery integration test (distinct from ticket-based loopback tests).
/// Note: verifies local host mDNS announcement + discovery + `connect_announced`; physical
/// two-machine LAN discovery remains tracked separately until tested across two physical hosts.
#[tokio::test]
async fn test_mdns_local_discovery_announces_and_connects() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into()))
        .with_test_writer()
        .try_init();

    let cfg = LanTransportConfig {
        enable_mdns: true,
        interface_policy: InterfacePolicy::LanOnly,
        ..Default::default()
    };
    let ep_a = IrohEndpoint::bind(cfg.clone()).await.unwrap();
    let mut disc_a = ep_a
        .subscribe_discovery()
        .await
        .expect("mDNS discovery stream must be active when enable_mdns=true");
    let ep_b = IrohEndpoint::bind(cfg).await.unwrap();
    let target = ep_b.local_principal();

    let discovered = tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(ev) = disc_a.recv().await {
            if let DiscoveryEvent::Discovered(ann) = ev
                && ann.principal == target
            {
                return Some(ann);
            }
        }
        None
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for local mDNS peer discovery (ep_b bound={:?}, ticket={:?})",
            ep_b.bound_addrs(),
            ep_b.connection_ticket()
        )
    })
    .expect("discovery stream closed unexpectedly");

    assert!(
        !discovered.direct_addrs.is_empty(),
        "discovered mDNS announcement must include permitted direct addresses"
    );
    for sa in &discovered.direct_addrs {
        assert!(InterfacePolicy::LanOnly.permits_addr(sa.ip()));
    }

    let (ca, cb) = tokio::join!(ep_a.connect_announced(&discovered), async {
        ep_b.accept().await.expect("incoming")
    });
    let (ca, cb) = (ca.unwrap(), cb.unwrap());
    assert_eq!(ca.remote_principal(), ep_b.local_principal());
    assert_eq!(cb.remote_principal(), ep_a.local_principal());

    ep_a.close().await;
    ep_b.close().await;
}
