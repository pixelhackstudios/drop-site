//! Bounded single-file resume negotiation primitives.

use dropsite_identity::DeviceId;
use serde::{Deserialize, Serialize};

use crate::{
    BAO_CHUNK_GROUP_LOG, MAX_CONTROL_FRAME_BYTES, ProtocolError, TransferId, encode_cde_bounded,
};

pub const MAX_FILE_RESUME_RANGES: usize = 32;
const GROUP_BYTES: u64 = 1024 << BAO_CHUNK_GROUP_LOG;

/// Stable across attempts. This identifies an accepted transfer but confers no authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileResumeId(#[serde(with = "serde_bytes")] pub [u8; 16]);

/// Metadata and content agreed by the authenticated peers before payload streaming.
/// The receive destination and trust generation remain local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileResumeCommitment {
    pub id: FileResumeId,
    pub sender: DeviceId,
    pub receiver: DeviceId,
    pub file_name: String,
    pub total_bytes: u64,
    #[serde(with = "serde_bytes")]
    pub bao_root: [u8; 32],
}

/// Half-open byte range. Boundaries align to Bao groups except at the exact EOF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingFileRange {
    pub start: u64,
    pub end: u64,
}

/// Use a separate domain from either legacy single-file or folder commitments.
pub fn file_resume_attempt_commitment(
    session: &[u8; 32],
    attempt: TransferId,
    accepted: &FileResumeCommitment,
    missing: &[MissingFileRange],
) -> Result<[u8; 32], ProtocolError> {
    validate_file_resume_ranges(accepted.total_bytes, missing)?;
    let encoded = encode_cde_bounded(
        &(session, attempt, accepted, missing),
        MAX_CONTROL_FRAME_BYTES,
    )?;
    Ok(blake3::derive_key(
        "dropsite-v1-file-resume-attempt",
        &encoded,
    ))
}

pub fn validate_file_resume_ranges(
    total_bytes: u64,
    ranges: &[MissingFileRange],
) -> Result<(), ProtocolError> {
    if ranges.len() > MAX_FILE_RESUME_RANGES {
        return Err(ProtocolError::Violation(
            "too many single-file resume ranges".into(),
        ));
    }
    let mut previous_end = None;
    for range in ranges {
        if range.start >= range.end
            || range.end > total_bytes
            || !range.start.is_multiple_of(GROUP_BYTES)
            || (range.end != total_bytes && !range.end.is_multiple_of(GROUP_BYTES))
            || previous_end.is_some_and(|end| end >= range.start)
        {
            return Err(ProtocolError::Violation(
                "noncanonical single-file resume range".into(),
            ));
        }
        previous_end = Some(range.end);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_geometry_at_eof_and_integer_limits() {
        assert!(validate_file_resume_ranges(0, &[]).is_ok());
        assert!(validate_file_resume_ranges(1, &[MissingFileRange { start: 0, end: 1 }]).is_ok());
        let aligned = u64::MAX / GROUP_BYTES * GROUP_BYTES;
        assert!(
            validate_file_resume_ranges(
                u64::MAX,
                &[MissingFileRange {
                    start: aligned,
                    end: u64::MAX
                }]
            )
            .is_ok()
        );
        let range = |start, end| MissingFileRange { start, end };
        for invalid in [
            vec![range(0, GROUP_BYTES), range(GROUP_BYTES, GROUP_BYTES * 2)],
            vec![
                range(0, GROUP_BYTES * 2),
                range(GROUP_BYTES, GROUP_BYTES * 2),
            ],
            vec![range(GROUP_BYTES, GROUP_BYTES * 2), range(0, GROUP_BYTES)],
            vec![range(1, GROUP_BYTES)],
            vec![range(0, GROUP_BYTES - 1)],
            vec![range(GROUP_BYTES * 2, GROUP_BYTES * 3)],
        ] {
            assert!(validate_file_resume_ranges(GROUP_BYTES * 2, &invalid).is_err());
        }
        let fragmented: Vec<_> = (0..33)
            .map(|i| range(i * 2 * GROUP_BYTES, (i * 2 + 1) * GROUP_BYTES))
            .collect();
        assert!(validate_file_resume_ranges(100 * GROUP_BYTES, &fragmented[..32]).is_ok());
        assert!(validate_file_resume_ranges(100 * GROUP_BYTES, &fragmented).is_err());
    }

    #[test]
    fn attempt_commitment_binds_the_session_attempt_content_and_ranges() {
        let accepted = FileResumeCommitment {
            id: FileResumeId([1; 16]),
            sender: DeviceId::from_ed25519_bytes([2; 32]),
            receiver: DeviceId::from_ed25519_bytes([3; 32]),
            file_name: "sample".into(),
            total_bytes: 4,
            bao_root: [4; 32],
        };
        let attempt = TransferId([5; 16]);
        let missing = [MissingFileRange { start: 0, end: 4 }];
        let original =
            file_resume_attempt_commitment(&[6; 32], attempt, &accepted, &missing).unwrap();
        let hex: String = original.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            "bfb0391d60815403c67d72084f9a6cf74ef024e52da3b0fdfca948bb788f8873"
        );
        let mutations: [fn(&mut FileResumeCommitment); 5] = [
            |record| record.id.0[0] ^= 1,
            |record| record.sender = DeviceId::from_ed25519_bytes([9; 32]),
            |record| record.receiver = DeviceId::from_ed25519_bytes([9; 32]),
            |record| record.file_name.push('x'),
            |record| record.bao_root[0] ^= 1,
        ];
        for mutate in mutations {
            let mut changed = accepted.clone();
            mutate(&mut changed);
            assert_ne!(
                original,
                file_resume_attempt_commitment(&[6; 32], attempt, &changed, &missing).unwrap()
            );
        }
        let mut resized = accepted.clone();
        resized.total_bytes += 1;
        assert_ne!(
            file_resume_attempt_commitment(&[6; 32], attempt, &accepted, &[]).unwrap(),
            file_resume_attempt_commitment(&[6; 32], attempt, &resized, &[]).unwrap(),
        );
        assert_ne!(
            original,
            file_resume_attempt_commitment(&[7; 32], attempt, &accepted, &missing).unwrap()
        );
        assert_ne!(
            original,
            file_resume_attempt_commitment(&[6; 32], TransferId([8; 16]), &accepted, &missing)
                .unwrap()
        );
        assert_ne!(
            original,
            file_resume_attempt_commitment(&[6; 32], attempt, &accepted, &[]).unwrap()
        );
    }
}
