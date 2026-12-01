use std::fs::File;
use std::io;

use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::{ReadAt, valid_ranges};
use bao_tree::{BaoTree, ChunkNum, ChunkRanges};
use dropsite_protocol::file_resume::{MissingFileRange, validate_file_resume_ranges};

use crate::{BAO_BLOCK_SIZE, TransferError, expected_outboard_bytes};

pub(crate) const GROUP_BYTES: u64 = 16 * 1024;
const MAX_REUSABLE_ISLANDS: usize = 31;

pub(crate) struct RetainedBao<'a> {
    pub payload: &'a File,
    pub payload_size: u64,
    pub proof: &'a File,
    pub proof_size: u64,
    pub bao_root: [u8; 32],
    pub total: u64,
    pub checkpointed_prefix: u64,
}

struct CancelReadAt<'a, C> {
    file: &'a File,
    cancelled: &'a C,
}

impl<C: Fn() -> bool> ReadAt for CancelReadAt<'_, C> {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        if (self.cancelled)() {
            // ReadAt::read_exact_at transparently retries Interrupted.
            return Err(io::Error::other("Bao verification cancelled"));
        }
        ReadAt::read_at(self.file, pos, buf)
    }
}

impl RetainedBao<'_> {
    /// Authenticate each retained group. Limit verified islands so the
    /// complement fits the shared 32-range wire contract.
    pub fn missing_ranges(
        self,
        cancelled: impl Fn() -> bool,
    ) -> Result<Vec<MissingFileRange>, TransferError> {
        let Self {
            payload,
            payload_size,
            proof,
            proof_size,
            bao_root,
            total,
            checkpointed_prefix,
        } = self;
        if cancelled() {
            return Err(TransferError::Cancelled);
        }
        if checkpointed_prefix > payload_size
            || payload_size > total
            || (checkpointed_prefix != total && !checkpointed_prefix.is_multiple_of(GROUP_BYTES))
        {
            return Err(TransferError::Io(
                "resume payload length contradicts record".into(),
            ));
        }
        if proof_size != expected_outboard_bytes(total) {
            return Err(TransferError::Io(
                "resume proof length contradicts commitment".into(),
            ));
        }
        if total == 0 && bao_root != *blake3::hash(&[]).as_bytes() {
            return Err(TransferError::IntegrityMismatch(
                "empty resume Bao root mismatch".into(),
            ));
        }
        if checkpointed_prefix == 0 {
            return Ok(if total == 0 {
                Vec::new()
            } else {
                vec![MissingFileRange {
                    start: 0,
                    end: total,
                }]
            });
        }
        let tree = BaoTree::new(total, BAO_BLOCK_SIZE);
        let outboard = PreOrderOutboard {
            root: blake3::Hash::from(bao_root),
            tree,
            data: CancelReadAt {
                file: proof,
                cancelled: &cancelled,
            },
        };
        let requested =
            ChunkRanges::from(ChunkNum::full_chunks(0)..ChunkNum::chunks(checkpointed_prefix));
        let mut verified = Vec::<(u64, u64)>::new();
        let source = CancelReadAt {
            file: payload,
            cancelled: &cancelled,
        };
        for span in valid_ranges(outboard, source, &requested) {
            let span = span.map_err(|error| {
                if cancelled() {
                    TransferError::Cancelled
                } else {
                    TransferError::Io(format!("verify Bao proof failed: {error}"))
                }
            })?;
            let start = span.start.to_bytes();
            let end = span.end.to_bytes().min(checkpointed_prefix);
            if start >= end || !start.is_multiple_of(GROUP_BYTES) {
                continue;
            }
            if end != total && !end.is_multiple_of(GROUP_BYTES) {
                continue;
            }
            if let Some(last) = verified.last_mut()
                && last.1 == start
            {
                last.1 = end;
                continue;
            }
            if verified.len() == MAX_REUSABLE_ISLANDS {
                break;
            }
            verified.push((start, end));
        }
        let mut missing = Vec::new();
        let mut cursor = 0;
        for (start, end) in verified {
            if cursor < start {
                missing.push(MissingFileRange {
                    start: cursor,
                    end: start,
                });
            }
            cursor = end;
        }
        if cursor < total {
            missing.push(MissingFileRange {
                start: cursor,
                end: total,
            });
        }
        validate_file_resume_ranges(total, &missing)?;
        Ok(missing)
    }
}

#[cfg(test)]
mod tests {
    use bao_tree::io::sync::CreateOutboard;
    use std::io::{Seek, SeekFrom, Write};

    use super::*;

    #[test]
    fn fragmented_checkpoint_keeps_the_first_bounded_set_of_verified_islands() {
        let group_count = 128u64;
        let total = GROUP_BYTES * group_count;
        let mut payload = tempfile::tempfile().unwrap();
        let valid_group = vec![0x56; GROUP_BYTES as usize];
        for _ in 0..group_count {
            payload.write_all(&valid_group).unwrap();
        }
        payload.rewind().unwrap();
        let tree = BaoTree::new(total, BAO_BLOCK_SIZE);
        let mut outboard = PreOrderOutboard {
            root: blake3::hash(&[]),
            tree,
            data: tempfile::tempfile().unwrap(),
        };
        outboard.init_from(&mut payload).unwrap();
        for group in (1..group_count).step_by(2) {
            payload.seek(SeekFrom::Start(group * GROUP_BYTES)).unwrap();
            payload.write_all(&[0x32]).unwrap();
        }
        let ranges = RetainedBao {
            payload: &payload,
            payload_size: total,
            proof: &outboard.data,
            proof_size: outboard.data.metadata().unwrap().len(),
            bao_root: *outboard.root.as_bytes(),
            total,
            checkpointed_prefix: total,
        }
        .missing_ranges(|| false)
        .unwrap();
        assert!(ranges.len() <= 32);
        for group in (1..group_count).step_by(2) {
            let start = group * GROUP_BYTES;
            assert!(
                ranges
                    .iter()
                    .any(|range| range.start <= start && range.end >= start + GROUP_BYTES)
            );
        }
        let requested = ranges
            .iter()
            .map(|range| range.end - range.start)
            .sum::<u64>();
        assert_eq!(requested, 1_589_248);
        assert_eq!(requested - total / 2, 540_672);
    }
}
