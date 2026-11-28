//! Resume capacity fallback negotiation (owner decision D4).

use dropsite_identity::DeviceId;
use dropsite_protocol::TransferId;
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId};
use dropsite_protocol::file_resume_wire::{
    FILE_RESUME_VERSION, FileResumeFrame, FileResumeMessage, FileResumeNegotiation,
    ResumeWireActor, ResumeWirePhase,
};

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
fn decline_frames_round_trip() {
    for message in [
        FileResumeMessage::Decline,
        FileResumeMessage::Declined { id: accepted().id },
    ] {
        let encoded = frame(message.clone()).encode().unwrap();
        assert_eq!(FileResumeFrame::decode(&encoded).unwrap().message, message);
    }
}

/// Either peer may decline only before the bilateral commitment exists.
#[test]
fn decline_is_valid_only_before_bilateral_commitment() {
    use ResumeWireActor::{Receiver, Sender};
    let record = accepted();
    let session = [5; 32];
    let attempt = TransferId([6; 16]);

    let mut sender_declines = FileResumeNegotiation::initial(&record, &session, attempt);
    sender_declines
        .observe(Sender, &frame(FileResumeMessage::Decline))
        .unwrap();
    assert_eq!(sender_declines.phase(), ResumeWirePhase::Declined);
    assert!(
        sender_declines
            .observe(Sender, &frame(FileResumeMessage::Commit(record.clone())))
            .is_err()
    );

    let mut receiver_declines = FileResumeNegotiation::initial(&record, &session, attempt);
    receiver_declines
        .observe(Sender, &frame(FileResumeMessage::Commit(record.clone())))
        .unwrap();
    assert!(
        receiver_declines
            .observe(
                Receiver,
                &frame(FileResumeMessage::Declined {
                    id: FileResumeId([9; 16])
                })
            )
            .is_err(),
        "a decline must name the offered commitment"
    );
    receiver_declines
        .observe(
            Receiver,
            &frame(FileResumeMessage::Declined { id: record.id }),
        )
        .unwrap();
    assert_eq!(receiver_declines.phase(), ResumeWirePhase::Declined);

    let mut committed = FileResumeNegotiation::initial(&record, &session, attempt);
    committed
        .observe(Sender, &frame(FileResumeMessage::Commit(record.clone())))
        .unwrap();
    committed
        .observe(
            Receiver,
            &frame(FileResumeMessage::Committed { id: record.id }),
        )
        .unwrap();
    assert!(
        committed
            .observe(
                Receiver,
                &frame(FileResumeMessage::Declined { id: record.id })
            )
            .is_err(),
        "a committed transfer must never be downgraded"
    );
    assert!(
        committed
            .observe(Sender, &frame(FileResumeMessage::Decline))
            .is_err()
    );

    let mut retry = FileResumeNegotiation::retry(&record, &session, attempt);
    assert!(
        retry
            .observe(Sender, &frame(FileResumeMessage::Decline))
            .is_err(),
        "an explicit retry is never downgraded"
    );
}
