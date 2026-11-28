use iroh::endpoint::{Connection, RecvStream, SendStream};

use crate::{TransportError, TransportPrincipal};

/// Authenticated 1-RTT QUIC peer connection (no 0-RTT application data permitted, `INV-NET-04`).
#[derive(Clone)]
pub struct IrohConnection {
    pub(crate) inner: Connection,
}

pub struct IrohSendStream {
    pub(crate) inner: SendStream,
}

pub struct IrohRecvStream {
    pub(crate) inner: RecvStream,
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
        Ok((
            IrohSendStream { inner: send },
            IrohRecvStream { inner: recv },
        ))
    }

    pub async fn accept_bi(&self) -> Result<(IrohSendStream, IrohRecvStream), TransportError> {
        let (send, recv) = self
            .inner
            .accept_bi()
            .await
            .map_err(|e| TransportError::Stream(e.to_string()))?;
        Ok((
            IrohSendStream { inner: send },
            IrohRecvStream { inner: recv },
        ))
    }

    pub async fn open_uni(&self) -> Result<IrohSendStream, TransportError> {
        let send = self
            .inner
            .open_uni()
            .await
            .map_err(|e| TransportError::Stream(e.to_string()))?;
        Ok(IrohSendStream { inner: send })
    }

    pub async fn accept_uni(&self) -> Result<IrohRecvStream, TransportError> {
        let recv = self
            .inner
            .accept_uni()
            .await
            .map_err(|e| TransportError::Stream(e.to_string()))?;
        Ok(IrohRecvStream { inner: recv })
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

    pub fn reset(&mut self, code: u32) -> Result<(), TransportError> {
        self.inner
            .reset(code.into())
            .map_err(|e| TransportError::Stream(e.to_string()))
    }

    /// Wait until the peer's QUIC stack acknowledges receipt of all FIN-terminated stream data.
    pub async fn wait_acknowledged(&mut self) -> Result<(), TransportError> {
        match self.inner.stopped().await {
            Ok(None) => Ok(()),
            Ok(Some(code)) => Err(TransportError::Stream(format!(
                "peer stopped stream before completion (code {code})"
            ))),
            Err(e) => Err(TransportError::Stream(e.to_string())),
        }
    }
}

impl IrohRecvStream {
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransportError> {
        self.inner
            .read(buf)
            .await
            .map_err(|e| TransportError::Stream(e.to_string()))
    }

    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), TransportError> {
        self.inner
            .read_exact(buf)
            .await
            .map_err(|e| TransportError::Stream(e.to_string()))
    }

    pub fn stop(&mut self, code: u32) -> Result<(), TransportError> {
        self.inner
            .stop(code.into())
            .map_err(|e| TransportError::Stream(e.to_string()))
    }
}
