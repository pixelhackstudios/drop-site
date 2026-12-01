//! Each file's Bao response ends with a zero-length block. Multiple files can
//! share one admitted data stream without a per-file QUIC handshake.

use crate::{DEFAULT_SLAB_BYTES, TransferDataSink, TransferDataSource, TransferError};

pub(crate) struct SegmentSink<'a, S>(pub &'a mut S);

impl<S: TransferDataSink> TransferDataSink for SegmentSink<'_, S> {
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), TransferError> {
        for part in buf.chunks(DEFAULT_SLAB_BYTES) {
            self.0.write_all(&(part.len() as u32).to_be_bytes()).await?;
            self.0.write_all(part).await?;
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), TransferError> {
        Ok(())
    }
}

impl<S: TransferDataSink> SegmentSink<'_, S> {
    pub async fn end(self) -> Result<(), TransferError> {
        self.0.write_all(&0u32.to_be_bytes()).await
    }
}

pub(crate) struct SegmentSource<'a, S> {
    source: &'a mut S,
    remaining: usize,
    ended: bool,
    malformed: bool,
}

impl<'a, S> SegmentSource<'a, S> {
    pub fn new(source: &'a mut S) -> Self {
        Self {
            source,
            remaining: 0,
            ended: false,
            malformed: false,
        }
    }

    pub fn check_result(&self, result: Result<(), TransferError>) -> Result<(), TransferError> {
        if self.malformed || (self.ended && matches!(result, Err(TransferError::ResumeInterrupted)))
        {
            Err(TransferError::IntegrityMismatch(
                "invalid folder Bao segment boundary".into(),
            ))
        } else {
            result
        }
    }
}

impl<S: TransferDataSource> SegmentSource<'_, S> {
    async fn read_segment_bytes(&mut self, buf: &mut [u8]) -> Result<usize, TransferError> {
        match self.source.read(buf).await? {
            Some(count) if (1..=buf.len()).contains(&count) => Ok(count),
            Some(0) | None => Err(TransferError::ResumeInterrupted),
            Some(_) => {
                self.malformed = true;
                Err(TransferError::IntegrityMismatch(
                    "folder segment source returned an invalid byte count".into(),
                ))
            }
        }
    }
}

impl<S: TransferDataSource> TransferDataSource for SegmentSource<'_, S> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransferError> {
        if self.ended {
            return Ok(None);
        }
        if buf.is_empty() {
            return Ok(Some(0));
        }
        if self.remaining == 0 {
            let mut header = [0; 4];
            let mut offset = 0;
            while offset < header.len() {
                offset += self.read_segment_bytes(&mut header[offset..]).await?;
            }
            self.remaining = u32::from_be_bytes(header) as usize;
            if self.remaining > DEFAULT_SLAB_BYTES {
                self.malformed = true;
                return Err(TransferError::IntegrityMismatch(
                    "folder Bao block exceeds maximum size".into(),
                ));
            }
            if self.remaining == 0 {
                self.ended = true;
                return Ok(None);
            }
        }
        let limit = self.remaining.min(buf.len());
        let count = self.read_segment_bytes(&mut buf[..limit]).await?;
        self.remaining -= count;
        Ok(Some(count))
    }
}
