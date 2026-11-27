use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Instant;

use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, TransportAddr,
    endpoint::{Connection, PortmapperConfig, RecvStream, SendStream, presets},
};
use iroh_mdns_address_lookup::{DiscoveryEvent as IrohDiscEvent, MdnsAddressLookup};
use n0_future::StreamExt;
use tokio::sync::mpsc;
use tracing::{debug, warn};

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

/// Authenticated 1-RTT QUIC peer connection (no 0-RTT application data permitted, `INV-NET-04`).
#[derive(Clone)]
pub struct IrohConnection {
    inner: Connection,
}

pub struct IrohSendStream {
    inner: SendStream,
}

pub struct IrohRecvStream {
    inner: RecvStream,
}

impl IrohEndpoint {
    pub async fn bind(config: LanTransportConfig) -> Result<Self, TransportError> {
        let inner = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(PortmapperConfig::Disabled)
            .alpns(vec![config.alpn.clone()])
            .bind()
            .await
            .map_err(|e| TransportError::Bind(e.to_string()))?;

        let mdns = if config.enable_mdns {
            let lookup = MdnsAddressLookup::builder()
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

        debug!(principal = %TransportPrincipal(*inner.id().as_bytes()).short_hex(), "LAN transport bound");
        Ok(Self {
            inner,
            alpn: config.alpn,
            policy: config.interface_policy,
            mdns,
        })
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
            // Fall back to bound local socket addresses if address watcher has not settled yet.
            let local_addrs = self.inner.bound_sockets();
            for sa in local_addrs {
                if sa.ip().is_unspecified() {
                    let lo = match sa {
                        SocketAddr::V4(v4) => SocketAddr::from(([127, 0, 0, 1], v4.port())),
                        SocketAddr::V6(v6) => SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], v6.port())),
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

    /// Accept the next completed 1-RTT incoming connection (`None` when endpoint closes).
    pub async fn accept(&self) -> Option<Result<IrohConnection, TransportError>> {
        let incoming = self.inner.accept().await?;
        Some(
            incoming
                .await
                .map(|conn| IrohConnection { inner: conn })
                .map_err(|e| TransportError::Connect(e.to_string())),
        )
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
                            warn!("discovery peer cap ({MAX_DISCOVERED_PEERS}) reached; dropping announcement");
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

impl IrohConnection {
    pub fn remote_principal(&self) -> TransportPrincipal {
        TransportPrincipal(*self.inner.remote_id().as_bytes())
    }

    /// Export 32 bytes of RFC 5705 TLS 1.3 keying material bound to this active session.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
    ) -> Result<[u8; 32], TransportError> {
        let mut out = [0u8; 32];
        self.inner
            .export_keying_material(&mut out, label, context)
            .map_err(|e| TransportError::KeyExport(format!("{e:?}")))?;
        Ok(out)
    }

    pub async fn open_bi(&self) -> Result<(IrohSendStream, IrohRecvStream), TransportError> {
        let (send, recv) = self
            .inner
            .open_bi()
            .await
            .map_err(|e| TransportError::Stream(e.to_string()))?;
        Ok((IrohSendStream { inner: send }, IrohRecvStream { inner: recv }))
    }

    pub async fn accept_bi(&self) -> Result<(IrohSendStream, IrohRecvStream), TransportError> {
        let (send, recv) = self
            .inner
            .accept_bi()
            .await
            .map_err(|e| TransportError::Stream(e.to_string()))?;
        Ok((IrohSendStream { inner: send }, IrohRecvStream { inner: recv }))
    }

    pub fn close(&self, code: u32, reason: &[u8]) {
        self.inner.close(code.into(), reason);
    }
}

impl IrohSendStream {
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<(), TransportError> {
        self.inner
            .write_all(buf)
            .await
            .map_err(|e| TransportError::Stream(e.to_string()))
    }

    pub fn finish(&mut self) -> Result<(), TransportError> {
        self.inner
            .finish()
            .map_err(|e| TransportError::Stream(e.to_string()))
    }
}

impl IrohRecvStream {
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), TransportError> {
        self.inner
            .read_exact(buf)
            .await
            .map_err(|e| TransportError::Stream(e.to_string()))
    }
}
