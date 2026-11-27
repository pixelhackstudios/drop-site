use bao_tree::{BaoTree, BlockSize};
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, TransferId, TransferOffer, transfer_offer_commitment,
};

use crate::{TransferError, ValidatedFileName};

/// 16 KiB Bao chunk groups (`2^4 * 1024 = 16384` bytes), matching ADR-0004 and `PROTOCOL.md` §5.
pub const BAO_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(BAO_CHUNK_GROUP_LOG);

/// Compute the exact on-disk size in bytes of a pre-order `bao-tree` outboard for `total_bytes`.
/// For 16 KiB chunk groups this is ~0.39% of `total_bytes` (0 bytes when `total_bytes <= 16 KiB`).
pub fn expected_outboard_bytes(total_bytes: u64) -> u64 {
    BaoTree::new(total_bytes, BAO_BLOCK_SIZE).outboard_size()
}

/// Validated M1.2 single-file offer metadata.
/// Can only be constructed after passing `PROTOCOL.md` bounds and `INV-FS-01` filename checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSingleFileOffer {
    pub transfer_id: TransferId,
    pub file_name: ValidatedFileName,
    pub total_bytes: u64,
    pub chunk_group_log: u8,
    pub offer_commitment: [u8; 32],
}

impl ValidatedSingleFileOffer {
    pub fn validate(h_id: &[u8; 32], offer: &TransferOffer) -> Result<Self, TransferError> {
        offer.validate_bounds()?;
        let file_name = ValidatedFileName::parse(&offer.file_name)?;
        let offer_commitment = transfer_offer_commitment(h_id, offer)?;
        Ok(Self {
            transfer_id: offer.transfer_id,
            file_name,
            total_bytes: offer.total_bytes,
            chunk_group_log: offer.chunk_group_log,
            offer_commitment,
        })
    }
}
