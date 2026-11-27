use std::time::Duration;

use dropsite_transport::{
    ConnectionTicket, EgressMonitor, EgressObservation, InterfacePolicy, IrohEndpoint,
    LanTransportConfig, TransportPrincipal,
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
            assert!(external_remotes.is_empty(), "external remotes: {external_remotes:?}");
        }
        EgressObservation::Unsupported { .. } => {
            assert!(!obs.is_verified_clean());
        }
    }
}
