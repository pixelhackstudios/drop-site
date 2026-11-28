use bao_tree::blake3;
use positioned_io::WriteAt;
use spike_transfer_resume::{
    AttemptSlot, Commitment, GROUP, Result, Stage, canonical_ranges, chunks, matching_commitments,
    prepare, range_bytes, transfer, write_fixture,
};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{Arc, Barrier},
};

struct Fixture {
    _root: tempfile::TempDir,
    source: PathBuf,
    board: PathBuf,
    stage: PathBuf,
    commitment: Commitment,
}

impl Fixture {
    fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        let source = root.path().join("source");
        let board = root.path().join("board");
        let stage = root.path().join("stage");
        write_fixture(&source, GROUP * 16 - 123, 8)?;
        let commitment = prepare(&source, File::create(&board)?)?;
        Stage::new(&stage).create(commitment)?;
        Ok(Self {
            _root: root,
            source,
            board,
            stage,
            commitment,
        })
    }

    fn child(&self, command: &str) -> Command {
        let mut child = Command::new(env!("CARGO_BIN_EXE_spike-transfer-resume"));
        child.arg(command).arg(&self.stage);
        if command == "checkpoint" {
            child.arg(&self.source).arg(&self.board);
        }
        child
            .arg(self.commitment.bytes.to_string())
            .arg(self.commitment.root.to_hex().as_str());
        child
    }

    fn save_in_child(&self, end: u64, fail_at: &str) -> Result<Output> {
        Ok(self
            .child("checkpoint")
            .arg(end.to_string())
            .arg(fail_at)
            .output()?)
    }

    fn expect_recovered(&self, prefix: u64, valid: u64) -> Result<()> {
        let child = self.child("recover").output()?;
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert_eq!(
            String::from_utf8(child.stdout)?,
            format!("{prefix} {valid}\n")
        );
        Ok(())
    }
}

#[test]
fn fresh_process_reopens_checkpoint_after_each_boundary() -> Result<()> {
    for (boundary, replaced) in [
        ("before-payload-flush", false),
        ("after-payload-flush", false),
        ("after-proof-flush", false),
        ("after-temp-flush", false),
        ("after-replace", true),
        ("after-directory-sync", true),
    ] {
        let fixture = Fixture::new()?;
        let first = GROUP * 2;
        let second = GROUP * 4;
        assert!(fixture.save_in_child(first, "none")?.status.success());
        let interrupted = fixture.save_in_child(second, boundary)?;
        assert_eq!(interrupted.status.code(), Some(73), "{boundary}");
        let expected = if replaced { second } else { first };
        fixture.expect_recovered(expected, expected)?;
    }
    Ok(())
}

fn overwrite(path: &Path, offset: u64) -> Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.write_all_at(offset, &[0x5c; 64])?;
    file.sync_all()?;
    Ok(())
}

#[test]
fn receiver_validates_fragmented_ranges_and_rejects_independent_corruption() -> Result<()> {
    let fixture = Fixture::new()?;
    let span = GROUP * 6;
    assert!(fixture.save_in_child(span, "none")?.status.success());
    let stage = Stage::new(&fixture.stage);
    let untouched = chunks(0..GROUP * 2);
    let mut fragmented = untouched.clone();
    fragmented.union_with(&chunks(GROUP * 4..span));
    assert_eq!(stage.reusable(fixture.commitment, &fragmented)?, fragmented);
    overwrite(&stage.path("payload"), 4 * GROUP + 13)?;
    let mut valid = fragmented.clone();
    valid.difference_with(&chunks(4 * GROUP..5 * GROUP));
    assert_eq!(stage.reusable(fixture.commitment, &fragmented)?, valid);
    fixture.expect_recovered(span, span - GROUP)?;
    let damaged = chunks(4 * GROUP..5 * GROUP);
    transfer(
        &fixture.source,
        File::open(&fixture.board)?,
        &stage,
        fixture.commitment,
        &damaged,
    )?;
    fixture.expect_recovered(span, span)?;
    overwrite(&stage.path("proof"), 0)?;
    fixture.expect_recovered(span, 0)?;
    fs::write(stage.path("checkpoint"), [0xff; 8])?;
    assert!(!fixture.child("recover").output()?.status.success());
    Ok(())
}

#[test]
fn exact_end_and_short_final_group_round_trip() -> Result<()> {
    let fixture = Fixture::new()?;
    let end = fixture.commitment.bytes;
    assert!(fixture.save_in_child(end, "none")?.status.success());
    fixture.expect_recovered(end, end)?;
    let stage = Stage::new(&fixture.stage);
    assert_eq!(fs::read(&fixture.source)?, fs::read(stage.path("payload"))?);
    assert_eq!(range_bytes(&chunks(0..end), end), end);
    Ok(())
}

#[test]
fn partial_commit_and_same_size_source_changes_never_match() {
    let original = Commitment {
        bytes: 77,
        root: blake3::hash(b"original"),
    };
    let changed = Commitment {
        bytes: 77,
        root: blake3::hash(b"changed"),
    };
    assert!(!matching_commitments(None, None));
    assert!(!matching_commitments(Some(original), None));
    assert!(!matching_commitments(None, Some(original)));
    assert!(!matching_commitments(Some(original), Some(changed)));
    assert!(matching_commitments(Some(original), Some(original)));
}

#[test]
fn simultaneous_retry_accepts_sender_only_and_rejects_superseded_data() {
    let slot = Arc::new(AttemptSlot::default());
    let barrier = Arc::new(Barrier::new(3));
    let contenders = [(false, 8), (true, 10), (true, 11)].map(|(sender, id)| {
        let barrier = Arc::clone(&barrier);
        let slot = Arc::clone(&slot);
        std::thread::spawn(move || {
            barrier.wait();
            (id, slot.admit(sender, id))
        })
    });
    let winners: Vec<_> = contenders
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .filter_map(|(session, admitted)| admitted.then_some(session))
        .collect();
    assert_eq!(winners.len(), 1);
    let first = winners[0];
    assert_ne!(first, 8);
    assert!(slot.accepts_data(first));
    slot.release(first);
    assert!(slot.admit(true, 12));
    slot.release(first);
    assert!(!slot.accepts_data(first));
    assert!(slot.accepts_data(12));
}

#[test]
fn range_limits_reject_fragmentation_and_noncanonical_geometry() -> Result<()> {
    let exact_end = 256 * GROUP - 123;
    for limit in [16, 32, 64] {
        let mut proposal: Vec<_> = (0..limit as u64)
            .map(|i| (2 * i * GROUP)..((2 * i + 1) * GROUP))
            .collect();
        assert_eq!(
            range_bytes(&canonical_ranges(&proposal, exact_end, limit)?, exact_end),
            limit as u64 * GROUP
        );
        proposal.push(254 * GROUP..exact_end);
        assert!(canonical_ranges(&proposal, exact_end, limit).is_err());
        assert!(canonical_ranges(&proposal, exact_end, limit + 1).is_ok());
    }
    let rejected = [
        vec![0..GROUP, GROUP..(2 * GROUP)],
        vec![GROUP..(3 * GROUP), (2 * GROUP)..(4 * GROUP)],
        vec![(2 * GROUP)..(3 * GROUP), 0..GROUP],
    ];
    for invalid in [1..GROUP, GROUP..GROUP, (255 * GROUP)..u64::MAX] {
        assert!(canonical_ranges(std::slice::from_ref(&invalid), exact_end, 64).is_err());
    }
    for proposal in rejected {
        assert!(canonical_ranges(&proposal, exact_end, 64).is_err());
    }
    Ok(())
}
