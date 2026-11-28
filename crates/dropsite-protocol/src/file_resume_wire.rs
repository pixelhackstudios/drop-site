//! Versioned control frames for establishing and retrying single-file resume.

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::file_resume::{
    FileResumeCommitment, FileResumeId, MAX_FILE_RESUME_RANGES, MissingFileRange,
    file_resume_attempt_commitment, validate_file_resume_ranges,
};
use crate::{
    BAO_CHUNK_GROUP_LOG, PROTOCOL_VERSION_V1, ProtocolError, TransferId, TransferOffer,
    decode_canonical_bounded_with_limits, encode_cde_bounded,
};

pub const EXT_CAP_FILE_RESUME_V1: &str = "dropsite.file-resume.v1";
pub const FILE_RESUME_VERSION: u16 = 1;
pub const MAX_FILE_RESUME_FRAME_BYTES: usize = 4096;
// Missing has two envelope fields, one enum entry, and four message fields.
// Each interval adds its array element and two fields.
pub const MAX_FILE_RESUME_COLLECTION_ITEMS: usize = 2 + 1 + 4 + 3 * MAX_FILE_RESUME_RANGES;
/// Upper bound for the connection ticket carried by a receiver retry intent.
pub const MAX_RESUME_INTENT_TICKET_BYTES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileResumeFrame {
    pub version: u16,
    pub message: FileResumeMessage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileResumeMessage {
    /// Sent after the sender has persisted the original acceptance and commitment.
    Commit(FileResumeCommitment),
    /// Sent after the receiver has persisted the independently checked commitment.
    Committed { id: FileResumeId },
    /// Sent by the sender in place of `Commit` when it cannot retain another
    /// resumable transfer. No durable state exists; both peers continue the
    /// ordinary single-file exchange (owner decision D4).
    Decline,
    /// Sent by the receiver in place of `Committed` when it cannot retain
    /// another resumable transfer. It persisted nothing; the sender removes
    /// its record and both peers continue the ordinary exchange.
    Declined { id: FileResumeId },
    /// The original sender initiates retry on a fresh authenticated attempt.
    Retry {
        id: FileResumeId,
        attempt: TransferId,
    },
    /// The receiver supplies only ranges missing after local proof validation.
    Missing {
        id: FileResumeId,
        attempt: TransferId,
        ranges: Vec<MissingFileRange>,
        #[serde(with = "serde_bytes")]
        binding: [u8; 32],
    },
    /// The sender accepts the exact session-bound request.
    Start {
        id: FileResumeId,
        attempt: TransferId,
        #[serde(with = "serde_bytes")]
        binding: [u8; 32],
    },
    /// The receiver asks the original sender to start a retry from `ticket`.
    /// It authorizes nothing. The sender runs its ordinary retry, which
    /// authenticates the receiver afresh. Never valid inside a negotiation.
    Intent { id: FileResumeId, ticket: String },
    /// The sender started, or coalesced into, a retry for `id`.
    IntentAccepted { id: FileResumeId },
}

impl FileResumeFrame {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        encode_cde_bounded(self, MAX_FILE_RESUME_FRAME_BYTES)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let frame: Self = decode_canonical_bounded_with_limits(
            bytes,
            MAX_FILE_RESUME_FRAME_BYTES,
            8,
            MAX_FILE_RESUME_COLLECTION_ITEMS,
        )?;
        frame.validate()?;
        Ok(frame)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.version != FILE_RESUME_VERSION {
            return Err(ProtocolError::Violation(
                "unsupported single-file resume frame version".into(),
            ));
        }
        match &self.message {
            FileResumeMessage::Commit(accepted) => TransferOffer {
                version: PROTOCOL_VERSION_V1,
                transfer_id: TransferId(accepted.id.0),
                file_name: accepted.file_name.clone(),
                total_bytes: accepted.total_bytes,
                chunk_group_log: BAO_CHUNK_GROUP_LOG,
            }
            .validate_bounds(),
            FileResumeMessage::Missing { ranges, .. } => {
                // The exact EOF is validated by the negotiation against local durable state.
                let maximum_end = ranges.last().map_or(0, |range| range.end);
                validate_file_resume_ranges(maximum_end, ranges)
            }
            FileResumeMessage::Intent { ticket, .. }
                if ticket.is_empty() || ticket.len() > MAX_RESUME_INTENT_TICKET_BYTES =>
            {
                Err(ProtocolError::Violation(
                    "single-file resume intent ticket out of bounds".into(),
                ))
            }
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeWireActor {
    Sender,
    Receiver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeWirePhase {
    AwaitCommit,
    AwaitCommitted,
    Committed,
    /// Resume was declined before any bilateral commitment; ordinary transfer.
    Declined,
    AwaitRetry,
    AwaitMissing,
    AwaitStart,
    Streaming,
}

/// Validates wire order and attempt binding. The caller supplies a commitment
/// from authenticated, authorized local state and owns durability and consent.
pub struct FileResumeNegotiation<'a> {
    accepted: &'a FileResumeCommitment,
    session: &'a [u8; 32],
    attempt: TransferId,
    phase: ResumeWirePhase,
    binding: Option<[u8; 32]>,
}

impl<'a> FileResumeNegotiation<'a> {
    pub fn initial(
        accepted: &'a FileResumeCommitment,
        session: &'a [u8; 32],
        attempt: TransferId,
    ) -> Self {
        Self::new(accepted, session, attempt, ResumeWirePhase::AwaitCommit)
    }

    pub fn retry(
        accepted: &'a FileResumeCommitment,
        session: &'a [u8; 32],
        attempt: TransferId,
    ) -> Self {
        Self::new(accepted, session, attempt, ResumeWirePhase::AwaitRetry)
    }

    fn new(
        accepted: &'a FileResumeCommitment,
        session: &'a [u8; 32],
        attempt: TransferId,
        phase: ResumeWirePhase,
    ) -> Self {
        Self {
            accepted,
            session,
            attempt,
            phase,
            binding: None,
        }
    }

    pub fn phase(&self) -> ResumeWirePhase {
        self.phase
    }

    pub(crate) fn streaming_parts(
        &self,
    ) -> Result<(TransferOffer, [u8; 32], [u8; 32]), ProtocolError> {
        let binding = self
            .binding
            .filter(|_| self.phase == ResumeWirePhase::Streaming)
            .ok_or_else(|| ProtocolError::Violation("resume attempt has not started".into()))?;
        Ok((
            TransferOffer {
                version: PROTOCOL_VERSION_V1,
                transfer_id: self.attempt,
                file_name: self.accepted.file_name.clone(),
                total_bytes: self.accepted.total_bytes,
                chunk_group_log: BAO_CHUNK_GROUP_LOG,
            },
            binding,
            self.accepted.bao_root,
        ))
    }

    pub fn observe(
        &mut self,
        actor: ResumeWireActor,
        frame: &FileResumeFrame,
    ) -> Result<(), ProtocolError> {
        frame.validate()?;
        use FileResumeMessage as Msg;
        use ResumeWireActor::{Receiver, Sender};
        use ResumeWirePhase as Phase;
        let id_matches = |id: &FileResumeId| *id == self.accepted.id;
        let attempt_matches =
            |id: &FileResumeId, attempt: &TransferId| id_matches(id) && *attempt == self.attempt;
        self.phase = match (self.phase, actor, &frame.message) {
            (Phase::AwaitCommit, Sender, Msg::Commit(record)) if record == self.accepted => {
                Phase::AwaitCommitted
            }
            (Phase::AwaitCommitted, Receiver, Msg::Committed { id }) if id_matches(id) => {
                Phase::Committed
            }
            (Phase::AwaitCommit, Sender, Msg::Decline) => Phase::Declined,
            (Phase::AwaitCommitted, Receiver, Msg::Declined { id }) if id_matches(id) => {
                Phase::Declined
            }
            (Phase::AwaitRetry, Sender, Msg::Retry { id, attempt })
                if attempt_matches(id, attempt) =>
            {
                Phase::AwaitMissing
            }
            (
                Phase::AwaitMissing,
                Receiver,
                Msg::Missing {
                    id,
                    attempt,
                    ranges,
                    binding,
                },
            ) if attempt_matches(id, attempt) => {
                let expected = file_resume_attempt_commitment(
                    self.session,
                    self.attempt,
                    self.accepted,
                    ranges,
                )?;
                if !bool::from(expected.ct_eq(binding)) {
                    return Err(ProtocolError::Violation(
                        "single-file resume request binding mismatch".into(),
                    ));
                }
                self.binding = Some(expected);
                Phase::AwaitStart
            }
            (
                Phase::AwaitStart,
                Sender,
                Msg::Start {
                    id,
                    attempt,
                    binding,
                },
            ) if attempt_matches(id, attempt)
                && self
                    .binding
                    .is_some_and(|expected| bool::from(expected.ct_eq(binding))) =>
            {
                Phase::Streaming
            }
            _ => {
                return Err(ProtocolError::Violation(
                    "unexpected single-file resume frame".into(),
                ));
            }
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dropsite_identity::DeviceId;

    fn accepted() -> FileResumeCommitment {
        FileResumeCommitment {
            id: FileResumeId([1; 16]),
            sender: DeviceId::from_ed25519_bytes([2; 32]),
            receiver: DeviceId::from_ed25519_bytes([3; 32]),
            file_name: "fixture.bin".into(),
            total_bytes: 17,
            bao_root: [4; 32],
        }
    }

    fn frame(message: FileResumeMessage) -> FileResumeFrame {
        FileResumeFrame {
            version: FILE_RESUME_VERSION,
            message,
        }
    }

    #[test]
    fn all_supported_range_counts_round_trip() {
        for count in (0..=32).rev() {
            let ranges = (0..count)
                .map(|index| MissingFileRange {
                    start: index * 32768,
                    end: index * 32768 + 16384,
                })
                .collect();
            let request = frame(FileResumeMessage::Missing {
                id: accepted().id,
                attempt: TransferId([6; 16]),
                ranges,
                binding: [7; 32],
            });
            let bytes = request.encode().unwrap();
            assert_eq!(
                FileResumeFrame::decode(&bytes)
                    .unwrap_or_else(|err| panic!("{count} ranges: {err}")),
                request
            );
            let wrapped = crate::TransferMessage::Resume(request.clone());
            let wrapped_bytes =
                encode_cde_bounded(&wrapped, crate::MAX_CONTROL_FRAME_BYTES).unwrap();
            let decoded: crate::TransferMessage = decode_canonical_bounded_with_limits(
                &wrapped_bytes,
                crate::MAX_CONTROL_FRAME_BYTES,
                8,
                MAX_FILE_RESUME_COLLECTION_ITEMS + 1,
            )
            .unwrap_or_else(|err| panic!("wrapped {count} ranges: {err}"));
            assert_eq!(decoded, wrapped);
        }
    }

    #[test]
    fn original_commit_requires_the_expected_record_and_receiver_ack() {
        let accepted = accepted();
        let id = accepted.id;
        let mut wire = FileResumeNegotiation::initial(&accepted, &[5; 32], TransferId([6; 16]));
        let ack = frame(FileResumeMessage::Committed { id });
        assert!(wire.observe(ResumeWireActor::Receiver, &ack).is_err());
        let mut different = accepted.clone();
        different.bao_root[0] ^= 1;
        assert!(
            wire.observe(
                ResumeWireActor::Sender,
                &frame(FileResumeMessage::Commit(different))
            )
            .is_err()
        );
        let commit = frame(FileResumeMessage::Commit(accepted.clone()));
        assert_eq!(
            FileResumeFrame::decode(&commit.encode().unwrap()).unwrap(),
            commit
        );
        wire.observe(ResumeWireActor::Sender, &commit).unwrap();
        assert!(wire.observe(ResumeWireActor::Sender, &ack).is_err());
        wire.observe(ResumeWireActor::Receiver, &ack).unwrap();
        assert_eq!(wire.phase(), ResumeWirePhase::Committed);
    }

    #[test]
    fn retry_rejects_wrong_direction_wrong_session_and_replay() {
        let accepted = accepted();
        let id = accepted.id;
        let attempt = TransferId([6; 16]);
        let session = [5; 32];
        let ranges = vec![MissingFileRange { start: 0, end: 17 }];
        let binding =
            file_resume_attempt_commitment(&session, attempt, &accepted, &ranges).unwrap();
        let stale = file_resume_attempt_commitment(&[7; 32], attempt, &accepted, &ranges).unwrap();
        let mut wire = FileResumeNegotiation::retry(&accepted, &session, attempt);
        let retry = frame(FileResumeMessage::Retry { id, attempt });
        let start = frame(FileResumeMessage::Start {
            id,
            attempt,
            binding,
        });
        assert!(wire.observe(ResumeWireActor::Receiver, &retry).is_err());
        assert!(wire.observe(ResumeWireActor::Sender, &start).is_err());
        wire.observe(ResumeWireActor::Sender, &retry).unwrap();
        let missing = |binding| {
            frame(FileResumeMessage::Missing {
                id,
                attempt,
                ranges: ranges.clone(),
                binding,
            })
        };
        assert!(
            wire.observe(ResumeWireActor::Receiver, &missing(stale))
                .is_err()
        );
        assert_eq!(wire.phase(), ResumeWirePhase::AwaitMissing);
        let request = missing(binding);
        assert_eq!(
            FileResumeFrame::decode(&request.encode().unwrap()).unwrap(),
            request
        );
        wire.observe(ResumeWireActor::Receiver, &request).unwrap();
        assert!(wire.observe(ResumeWireActor::Receiver, &request).is_err());
        wire.observe(ResumeWireActor::Sender, &start).unwrap();
        assert_eq!(wire.phase(), ResumeWirePhase::Streaming);
        assert!(wire.observe(ResumeWireActor::Sender, &start).is_err());
    }

    #[test]
    fn retry_intent_is_bounded_and_never_part_of_a_negotiation() {
        let id = accepted().id;
        let max = "t".repeat(MAX_RESUME_INTENT_TICKET_BYTES);
        let intent = frame(FileResumeMessage::Intent {
            id,
            ticket: max.clone(),
        });
        assert_eq!(
            FileResumeFrame::decode(&intent.encode().unwrap()).unwrap(),
            intent
        );
        for ticket in [String::new(), format!("{max}t")] {
            let bad = frame(FileResumeMessage::Intent { id, ticket });
            assert!(bad.encode().is_err());
            let bytes = encode_cde_bounded(&bad, MAX_FILE_RESUME_FRAME_BYTES).unwrap();
            assert!(FileResumeFrame::decode(&bytes).is_err());
        }
        let accepted_record = accepted();
        let session = [7; 32];
        let attempt = TransferId([8; 16]);
        for actor in [ResumeWireActor::Sender, ResumeWireActor::Receiver] {
            for message in [
                intent.clone(),
                frame(FileResumeMessage::IntentAccepted { id }),
            ] {
                let mut retry = FileResumeNegotiation::retry(&accepted_record, &session, attempt);
                assert!(retry.observe(actor, &message).is_err());
                let mut initial =
                    FileResumeNegotiation::initial(&accepted_record, &session, attempt);
                assert!(initial.observe(actor, &message).is_err());
            }
        }
    }

    #[test]
    fn decoder_rejects_unknown_versions_oversized_range_arrays_and_trailing_bytes() {
        let id = accepted().id;
        let mut value = frame(FileResumeMessage::Committed { id });
        value.version += 1;
        assert!(
            FileResumeFrame::decode(
                &encode_cde_bounded(&value, MAX_FILE_RESUME_FRAME_BYTES).unwrap()
            )
            .is_err()
        );
        let ranges = (0..33)
            .map(|i| MissingFileRange {
                start: i * 32768,
                end: i * 32768 + 16384,
            })
            .collect();
        let value = frame(FileResumeMessage::Missing {
            id,
            attempt: TransferId([6; 16]),
            ranges,
            binding: [0; 32],
        });
        assert!(
            FileResumeFrame::decode(
                &encode_cde_bounded(&value, MAX_FILE_RESUME_FRAME_BYTES).unwrap()
            )
            .is_err()
        );
        assert!(matches!(value.encode(), Err(ProtocolError::Violation(_))));
        let mut bytes = frame(FileResumeMessage::Committed { id }).encode().unwrap();
        bytes.push(0);
        assert!(FileResumeFrame::decode(&bytes).is_err());
    }
}
