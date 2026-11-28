use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Instant;

use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, TransportAddr,
    address_lookup::AddrFilter,
    endpoint::{Incoming, IncomingAddr, PortmapperConfig, presets},
};
use iroh_mdns_address_lookup::{DiscoveryEvent as IrohDiscEvent, MdnsAddressLookup};
use n0_future::StreamExt;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::iroh_conn::IrohConnection;
use crate::{
    ConnectionTicket, DiscoveryEvent, InterfacePolicy, LanTransportConfig, MAX_DISCOVERED_PEERS,
    PeerAnnouncement, TransportError, TransportPrincipal,
};

/// LAN-only DropSite endpoint backed internally by `iroh 1.5.0`.
/// Explicitly disables public relays, Pkarr/DNS lookups, and UPnP/SSDP portmapping (`INV-NET-01`/`02`).
#[derive(Clone)]
pub struct IrohEndpoint {
    inner: Endpoint,
    alpn: Vec<u8>,
    policy: InterfacePolicy,
    mdns: Option<MdnsAddressLookup>,
}

impl IrohEndpoint {
    pub async fn bind(config: LanTransportConfig) -> Result<Self, TransportError> {
        let mut builder = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(PortmapperConfig::Disabled)
            .alpns(vec![config.alpn.clone()]);

        // Enforce socket-level binding restrictions for LoopbackOnly or explicit bind_addrs.
        if !config.bind_addrs.is_empty() {
            builder = builder.clear_ip_transports();
            for &sa in &config.bind_addrs {
                if !config.interface_policy.permits_addr(sa.ip()) {
                    return Err(TransportError::Bind(format!(
                        "bind address {sa} violates {:?}",
                        config.interface_policy
                    )));
                }
                builder = builder
                    .bind_addr(sa)
                    .map_err(|e| TransportError::Bind(e.to_string()))?;
            }
        } else if config.interface_policy == InterfacePolicy::LoopbackOnly {
            builder = builder
                .clear_ip_transports()
                .bind_addr("127.0.0.1:0")
                .map_err(|e| TransportError::Bind(e.to_string()))?;
        }

        let inner = builder
            .bind()
            .await
            .map_err(|e| TransportError::Bind(e.to_string()))?;

        let mdns = if config.enable_mdns {
            let policy = config.interface_policy;
            let filter = AddrFilter::new(move |addrs: &Vec<TransportAddr>| {
                let filtered: Vec<TransportAddr> = addrs
                    .iter()
                    .filter(|addr| match addr {
                        TransportAddr::Ip(sa) => policy.permits_addr(sa.ip()),
                        _ => false,
                    })
                    .cloned()
                    .collect();
                Cow::Owned(filtered)
            });
            let lookup = MdnsAddressLookup::builder()
                .addr_filter(filter)
                .build(inner.id())
                .map_err(|e| TransportError::Discovery(e.to_string()))?;
            inner
                .address_lookup()
                .map_err(|e| TransportError::Discovery(format!("missing address lookup: {e}")))?
                .add(lookup.clone());
            Some(lookup)
        } else {
            None
        };

        debug!(
            principal = %TransportPrincipal(*inner.id().as_bytes()).short_hex(),
            bound = ?inner.bound_sockets(),
            "LAN transport bound"
        );
        Ok(Self {
            inner,
            alpn: config.alpn,
            policy: config.interface_policy,
            mdns,
        })
    }

    /// Return actual OS-bound local socket addresses for verification and diagnostics.
    pub fn bound_addrs(&self) -> Vec<SocketAddr> {
        self.inner.bound_sockets()
    }

    pub fn local_principal(&self) -> TransportPrincipal {
        TransportPrincipal(*self.inner.id().as_bytes())
    }

    /// Generate a shareable `ConnectionTicket` containing only addresses permitted by `InterfacePolicy`.
    pub fn connection_ticket(&self) -> Result<ConnectionTicket, TransportError> {
        let addr = self.inner.addr();
        let mut direct_addrs: Vec<SocketAddr> = addr
            .ip_addrs()
            .copied()
            .filter(|sa| self.policy.permits_addr(sa.ip()))
            .collect();
        if direct_addrs.is_empty() {
            for sa in self.inner.bound_sockets() {
                if sa.ip().is_unspecified() {
                    let lo = match sa {
                        SocketAddr::V4(v4) => SocketAddr::from(([127, 0, 0, 1], v4.port())),
                        SocketAddr::V6(v6) => {
                            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], v6.port()))
                        }
                    };
                    direct_addrs.push(lo);
                } else if self.policy.permits_addr(sa.ip()) {
                    direct_addrs.push(sa);
                }
            }
        }
        if direct_addrs.is_empty() {
            return Err(TransportError::InvalidTicket(
                "no permitted local addresses available for ticket".into(),
            ));
        }
        Ok(ConnectionTicket {
            version: 1,
            principal: self.local_principal(),
            direct_addrs,
        })
    }

    /// Dial a peer strictly via 1-RTT QUIC using a `ConnectionTicket`.
    pub async fn connect_ticket(
        &self,
        ticket: &ConnectionTicket,
    ) -> Result<IrohConnection, TransportError> {
        let id = EndpointId::from_bytes(&ticket.principal.0)
            .map_err(|e| TransportError::InvalidTicket(e.to_string()))?;
        let filtered: Vec<TransportAddr> = ticket
            .direct_addrs
            .iter()
            .copied()
            .filter(|sa| self.policy.permits_addr(sa.ip()))
            .map(TransportAddr::Ip)
            .collect();
        if filtered.is_empty() {
            return Err(TransportError::Connect(
                "ticket contains no addresses permitted by active InterfacePolicy".into(),
            ));
        }
        let addr = EndpointAddr::from_parts(id, filtered);
        let conn = self
            .inner
            .connect(addr, &self.alpn)
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        Ok(IrohConnection { inner: conn })
    }

    /// Dial a locally discovered peer by `TransportPrincipal` and direct address hints.
    pub async fn connect_announced(
        &self,
        announcement: &PeerAnnouncement,
    ) -> Result<IrohConnection, TransportError> {
        let ticket = ConnectionTicket {
            version: 1,
            principal: announcement.principal,
            direct_addrs: announcement.direct_addrs.clone(),
        };
        self.connect_ticket(&ticket).await
    }

    /// Accept the next incoming connection handle permitted by `InterfacePolicy` BEFORE completing
    /// the QUIC handshake so callers can enforce global connection budgets (`INV-PERF-03`) first.
    pub async fn accept_incoming(&self) -> Option<IrohIncoming> {
        loop {
            let incoming = self.inner.accept().await?;
            match incoming.remote_addr() {
                IncomingAddr::Ip(sa) if self.policy.permits_addr(sa.ip()) => {
                    return Some(IrohIncoming { inner: incoming });
                }
                disallowed => {
                    warn!(?disallowed, policy = ?self.policy, "refusing incoming connection outside InterfacePolicy");
                    incoming.refuse();
                }
            }
        }
    }

    /// Accept the next completed 1-RTT incoming connection permitted by `InterfacePolicy`.
    /// Disallowed remote IP classes or relayed paths are refused BEFORE handshake completion.
    pub async fn accept(&self) -> Option<Result<IrohConnection, TransportError>> {
        let incoming = self.accept_incoming().await?;
        Some(incoming.accept().await)
    }

    /// Subscribe to bounded local mDNS discovery events (capped at `MAX_DISCOVERED_PEERS`).
    pub async fn subscribe_discovery(&self) -> Option<mpsc::Receiver<DiscoveryEvent>> {
        let mdns = self.mdns.as_ref()?.clone();
        let policy = self.policy;
        let self_principal = self.local_principal();
        let (tx, rx) = mpsc::channel(64);
        let mut events = mdns.subscribe().await;
        tokio::spawn(async move {
            let mut seen: BTreeMap<TransportPrincipal, Instant> = BTreeMap::new();
            while let Some(ev) = events.next().await {
                match ev {
                    IrohDiscEvent::Discovered { endpoint_info, .. } => {
                        let principal = TransportPrincipal(*endpoint_info.endpoint_id.as_bytes());
                        if principal == self_principal {
                            continue;
                        }
                        if !seen.contains_key(&principal) && seen.len() >= MAX_DISCOVERED_PEERS {
                            warn!(
                                "discovery peer cap ({MAX_DISCOVERED_PEERS}) reached; dropping announcement"
                            );
                            continue;
                        }
                        let direct_addrs: Vec<SocketAddr> = endpoint_info
                            .data
                            .ip_addrs()
                            .copied()
                            .filter(|sa| policy.permits_addr(sa.ip()))
                            .collect();
                        if direct_addrs.is_empty() {
                            continue;
                        }
                        seen.insert(principal, Instant::now());
                        let ann = PeerAnnouncement {
                            principal,
                            direct_addrs,
                            user_hint: endpoint_info.data.user_data().map(|u| u.to_string()),
                        };
                        if tx.send(DiscoveryEvent::Discovered(ann)).await.is_err() {
                            break;
                        }
                    }
                    IrohDiscEvent::Expired { endpoint_id } => {
                        let principal = TransportPrincipal(*endpoint_id.as_bytes());
                        seen.remove(&principal);
                        if tx.send(DiscoveryEvent::Expired(principal)).await.is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        });
        Some(rx)
    }

    pub async fn close(&self) {
        self.inner.close().await;
    }
}

/// Pending incoming QUIC connection (pre-handshake completion), allowing admission checks
/// to refuse excess connections before allocating session state.
pub struct IrohIncoming {
    inner: Incoming,
}

impl IrohIncoming {
    pub async fn accept(self) -> Result<IrohConnection, TransportError> {
        self.inner
            .await
            .map(|conn| IrohConnection { inner: conn })
            .map_err(|e| TransportError::Connect(e.to_string()))
    }

    pub fn refuse(self) {
        self.inner.refuse();
    }
}
