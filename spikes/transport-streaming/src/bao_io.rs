use std::io;
use std::io::SeekFrom;

use bytes::Bytes;
use iroh_io::{AsyncSliceReader, AsyncStreamReader, AsyncStreamWriter};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

pub struct TokioFileSliceReader(pub tokio::fs::File);

impl AsyncSliceReader for TokioFileSliceReader {
    async fn read_at(&mut self, offset: u64, len: usize) -> io::Result<Bytes> {
        self.0.seek(SeekFrom::Start(offset)).await?;
        let mut buf = vec![0u8; len];
        let mut total = 0;
        while total < len {
            let n = self.0.read(&mut buf[total..]).await?;
            if n == 0 {
                break;
            }
            total += n;
        }
        buf.truncate(total);
        Ok(Bytes::from(buf))
    }

    async fn size(&mut self) -> io::Result<u64> {
        Ok(self.0.metadata().await?.len())
    }
}

pub struct TokioStreamWriter<'a>(pub &'a mut iroh::endpoint::SendStream);
pub struct TokioStreamReader<'a>(pub &'a mut iroh::endpoint::RecvStream);

impl AsyncStreamWriter for TokioStreamWriter<'_> {
    async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.write_all(data).await.map_err(io::Error::other)
    }
    async fn write_bytes(&mut self, data: Bytes) -> io::Result<()> {
        self.0.write_all(&data).await.map_err(io::Error::other)
    }
    async fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl AsyncStreamReader for TokioStreamReader<'_> {
    async fn read_bytes(&mut self, len: usize) -> io::Result<Bytes> {
        let mut buf = vec![0u8; len];
        self.0.read_exact(&mut buf).await.map_err(io::Error::other)?;
        Ok(Bytes::from(buf))
    }
    async fn read<const L: usize>(&mut self) -> io::Result<[u8; L]> {
        let mut buf = [0u8; L];
        self.0.read_exact(&mut buf).await.map_err(io::Error::other)?;
        Ok(buf)
    }
}
