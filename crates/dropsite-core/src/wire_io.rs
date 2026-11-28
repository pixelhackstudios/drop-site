use std::time::Duration;

use dropsite_protocol::{
    ProtocolError, decode_bounded, decode_canonical_bounded, encode_cde_bounded,
};
use dropsite_transport::{
    ConnectionTicket, IrohConnection, IrohEndpoint, IrohRecvStream, IrohSendStream,
};
use serde::{Deserialize, Serialize};

use crate::CoreError;

pub async fn connect_ticket_with_timeout(
    endpoint: &IrohEndpoint,
    ticket: &ConnectionTicket,
    deadline: Duration,
) -> Result<IrohConnection, CoreError> {
    tokio::time::timeout(deadline, endpoint.connect_ticket(ticket))
        .await
        .map_err(|_| CoreError::TimedOut("outbound QUIC connect timed out".into()))?
        .map_err(Into::into)
}

pub async fn open_bi_with_timeout(
    conn: &IrohConnection,
    deadline: Duration,
) -> Result<(IrohSendStream, IrohRecvStream), CoreError> {
    tokio::time::timeout(deadline, conn.open_bi())
        .await
        .map_err(|_| CoreError::TimedOut("open_bi stream setup timed out".into()))?
        .map_err(Into::into)
}

pub async fn write_stream_kind(send: &mut IrohSendStream, kind: u8) -> Result<(), CoreError> {
    send.write_all(&[kind]).await?;
    Ok(())
}

pub async fn write_stream_kind_with_timeout(
    send: &mut IrohSendStream,
    kind: u8,
    deadline: Duration,
) -> Result<(), CoreError> {
    tokio::time::timeout(deadline, write_stream_kind(send, kind))
        .await
        .map_err(|_| CoreError::TimedOut("write stream kind timed out".into()))?
}

pub async fn read_stream_kind(recv: &mut IrohRecvStream) -> Result<u8, CoreError> {
    let mut b = [0u8; 1];
    recv.read_exact(&mut b).await?;
    Ok(b[0])
}

pub async fn read_stream_kind_with_timeout(
    recv: &mut IrohRecvStream,
    deadline: Duration,
) -> Result<u8, CoreError> {
    tokio::time::timeout(deadline, read_stream_kind(recv))
        .await
        .map_err(|_| CoreError::TimedOut("read stream kind timed out".into()))?
}

pub async fn write_cbor_frame<T: Serialize>(
    send: &mut IrohSendStream,
    val: &T,
    max_bytes: usize,
) -> Result<(), CoreError> {
    let bytes = encode_cde_bounded(val, max_bytes)?;
    let len = (bytes.len() as u32).to_be_bytes();
    send.write_all(&len).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

pub async fn write_cbor_frame_with_timeout<T: Serialize>(
    send: &mut IrohSendStream,
    val: &T,
    max_bytes: usize,
    deadline: Duration,
) -> Result<(), CoreError> {
    tokio::time::timeout(deadline, write_cbor_frame(send, val, max_bytes))
        .await
        .map_err(|_| CoreError::TimedOut("write CBOR frame timed out".into()))?
}

async fn read_framed_bytes(
    recv: &mut IrohRecvStream,
    max_bytes: usize,
) -> Result<Vec<u8>, CoreError> {
    let mut len_b = [0u8; 4];
    recv.read_exact(&mut len_b).await?;
    let len = u32::from_be_bytes(len_b) as usize;
    if len > max_bytes {
        return Err(ProtocolError::FrameTooLarge {
            actual: len,
            limit: max_bytes,
        }
        .into());
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    Ok(buf)
}

pub async fn read_cbor_frame<T: for<'de> Deserialize<'de>>(
    recv: &mut IrohRecvStream,
    max_bytes: usize,
) -> Result<T, CoreError> {
    let buf = read_framed_bytes(recv, max_bytes).await?;
    Ok(decode_bounded(&buf, max_bytes)?)
}

pub async fn read_canonical_cbor_frame<T: Serialize + for<'de> Deserialize<'de>>(
    recv: &mut IrohRecvStream,
    max_bytes: usize,
) -> Result<T, CoreError> {
    let buf = read_framed_bytes(recv, max_bytes).await?;
    Ok(decode_canonical_bounded(&buf, max_bytes)?)
}

pub async fn read_cbor_frame_with_timeout<T: for<'de> Deserialize<'de>>(
    recv: &mut IrohRecvStream,
    max_bytes: usize,
    deadline: Duration,
) -> Result<T, CoreError> {
    tokio::time::timeout(deadline, read_cbor_frame(recv, max_bytes))
        .await
        .map_err(|_| CoreError::TimedOut("read CBOR frame timed out".into()))?
}

pub async fn read_canonical_cbor_frame_with_timeout<T: Serialize + for<'de> Deserialize<'de>>(
    recv: &mut IrohRecvStream,
    max_bytes: usize,
    deadline: Duration,
) -> Result<T, CoreError> {
    tokio::time::timeout(deadline, read_canonical_cbor_frame(recv, max_bytes))
        .await
        .map_err(|_| CoreError::TimedOut("read canonical CBOR frame timed out".into()))?
}

/// Read `[u32 BE len][body]`, decode strictly canonical CBOR, and return `(decoded, raw_frame)`
/// where `raw_frame` contains the exact length-prefixed wire bytes for replay into stream decoders.
pub async fn read_framed_prefix_and_canonical_with_timeout<
    T: Serialize + for<'de> Deserialize<'de>,
>(
    recv: &mut IrohRecvStream,
    max_bytes: usize,
    deadline: Duration,
) -> Result<(T, Vec<u8>), CoreError> {
    tokio::time::timeout(deadline, async {
        let mut len_b = [0u8; 4];
        recv.read_exact(&mut len_b).await?;
        let len = u32::from_be_bytes(len_b) as usize;
        if len == 0 || len > max_bytes {
            return Err(ProtocolError::FrameTooLarge {
                actual: len,
                limit: max_bytes,
            }
            .into());
        }
        let mut raw = vec![0u8; 4 + len];
        raw[..4].copy_from_slice(&len_b);
        recv.read_exact(&mut raw[4..]).await?;
        let decoded: T = decode_canonical_bounded(&raw[4..], max_bytes)?;
        Ok((decoded, raw))
    })
    .await
    .map_err(|_| CoreError::TimedOut("read framed canonical header timed out".into()))?
}
