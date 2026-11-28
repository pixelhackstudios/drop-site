use spike_transfer_resume::{
    AttemptSlot, GROUP, MIB, Result, Stage, chunks, prepare, range_bytes, transfer, write_fixture,
};
use std::{
    fs::{self, File},
    path::Path,
    process::Command,
    time::Instant,
};

const TOTAL: u64 = 128 * MIB;

#[derive(Clone, Copy)]
struct Reservation {
    occupied: u64,
    remaining: u64,
    metadata: u64,
    artifacts: usize,
    active: bool,
}

impl Reservation {
    fn recover(stage: &Stage, occupied: u64) -> Result<Self> {
        let proof = fs::metadata(stage.path("proof"))?.len();
        let checkpoint = match fs::metadata(stage.path("checkpoint")) {
            Ok(info) if info.len() == 8 => info.len(),
            Ok(_) => return Err("checkpoint metadata grew".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        };
        let artifacts = fs::read_dir(stage.path("payload").parent().ok_or("missing stage")?)?
            .collect::<std::io::Result<Vec<_>>>()?
            .len();
        Ok(Self {
            occupied,
            remaining: TOTAL
                .checked_sub(occupied)
                .ok_or("staging exceeds reservation")?,
            metadata: proof + checkpoint,
            artifacts,
            active: false,
        })
    }

    fn activate(&mut self) -> Result<()> {
        if self.active {
            return Err("reservation is already active".into());
        }
        self.active = true;
        Ok(())
    }

    fn total(self) -> u64 {
        self.occupied + self.remaining + self.metadata
    }
}

pub fn run(root: &Path, batch: u64) -> Result<()> {
    let work = tempfile::tempdir_in(root)?;
    let source = work.path().join("source");
    let board = work.path().join("outboard");
    write_fixture(&source, TOTAL, 12)?;
    let commitment = prepare(&source, File::create(&board)?)?;
    let stages = [
        Stage::new(&work.path().join("a")),
        Stage::new(&work.path().join("b")),
    ];
    let slots = [AttemptSlot::default(), AttemptSlot::default()];
    for stage in &stages {
        stage.create(commitment)?;
    }

    let mut payload = 0;
    let mut proof = 0;
    let mut syncs = 0;
    let mut unpublished = 0;
    let mut recovery_ms = 0;
    let mut recovered = Vec::new();
    let mut stale_rejections = 0;
    let mut peak_active = 0;
    let mut peak_reserved = 0;
    let mut peak_artifacts = 0;
    let exe = std::env::current_exe()?;
    let hash = commitment.root.to_hex();
    let start_time = Instant::now();

    // Interleave two transfers under the same per-transfer accounting model.
    for attempt in 1..=4u64 {
        let mut prefixes = [0; 2];
        let mut reservations = Vec::new();
        for (index, stage) in stages.iter().enumerate() {
            let begin = Instant::now();
            let output = Command::new(&exe)
                .arg("recover")
                .arg(
                    stage
                        .path("payload")
                        .parent()
                        .ok_or("missing stage parent")?,
                )
                .args([TOTAL.to_string().as_str(), hash.as_str()])
                .output()?;
            if !output.status.success() {
                return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
            }
            recovery_ms += begin.elapsed().as_millis();
            let prefix = stage.prefix(commitment)?;
            let expected = format!("{prefix} {prefix}\n");
            if output.stdout != expected.as_bytes() {
                return Err("fresh process failed to reconstruct verified progress".into());
            }
            if prefix != (attempt - 1) * TOTAL / 4 {
                return Err("unexpected durable prefix".into());
            }
            let mut reservation = Reservation::recover(stage, prefix)?;
            let reserved_before = reservation.total();
            reservation.activate()?;
            assert!(reservation.activate().is_err());
            assert_eq!(reservation.total(), reserved_before);
            reservations.push(reservation);
            assert!(slots[index].admit(true, attempt));
            assert!(!slots[index].admit(true, attempt + 100));
            assert!(
                slots[index]
                    .dispatch(attempt - 1, || -> Result<()> {
                        panic!("stale writer entered")
                    })
                    .is_err()
            );
            stale_rejections += 1;
            prefixes[index] = prefix;
        }
        peak_active = peak_active.max(reservations.iter().filter(|item| item.active).count());
        peak_reserved =
            peak_reserved.max(reservations.iter().map(|item| item.total()).sum::<u64>());
        peak_artifacts = peak_artifacts.max(
            reservations
                .iter()
                .map(|item| item.artifacts)
                .sum::<usize>(),
        );
        recovered.push(prefixes[0]);
        let target = attempt * TOTAL / 4;
        while prefixes[0] < target {
            for (index, stage) in stages.iter().enumerate() {
                let next = (prefixes[index] + batch).min(target);
                let info = slots[index].dispatch(attempt, || {
                    transfer(
                        &source,
                        File::open(&board)?,
                        stage,
                        commitment,
                        &chunks(prefixes[index]..next),
                    )
                })?;
                stage.save(next, |_| {})?;
                payload += info.payload;
                proof += info.proof;
                syncs += 4;
                prefixes[index] = next;
            }
        }
        for (index, stage) in stages.iter().enumerate() {
            if target != TOTAL {
                let extra = batch - GROUP;
                if extra != 0 {
                    let info = transfer(
                        &source,
                        File::open(&board)?,
                        stage,
                        commitment,
                        &chunks(target..target + extra),
                    )?;
                    unpublished += extra;
                    payload += info.payload;
                    proof += info.proof;
                }
            }
            assert_eq!(fs::metadata(stage.path("checkpoint"))?.len(), 8);
            assert_eq!(
                fs::read_dir(stage.path("payload").parent().unwrap())?.count(),
                3
            );
            slots[index].release(attempt);
            assert!(
                slots[index]
                    .dispatch(attempt, || -> Result<()> {
                        panic!("released writer entered")
                    })
                    .is_err()
            );
            stale_rejections += 1;
        }
    }
    assert_eq!(payload, TOTAL * 2 + unpublished);
    for stage in stages {
        let verified = stage.reusable(commitment, &chunks(0..TOTAL))?;
        assert_eq!(range_bytes(&verified, TOTAL), TOTAL);
    }
    println!(
        "repeated batch_bytes={batch} elapsed_ms={} recovered_prefixes={recovered:?} payload_bytes={payload} retransmitted_bytes={unpublished} max_uncheckpointed_bytes={} proof_bytes={proof} sync_ops={syncs} recovery_ms={recovery_ms} checkpoint_bytes_per_transfer=8 proof_file_bytes_per_transfer={} stable_payload_quota_bytes={} peak_modeled_total_bytes={peak_reserved} peak_staging_files={peak_artifacts} peak_active_reservations={peak_active} stale_attempts_rejected={stale_rejections}",
        start_time.elapsed().as_millis(),
        batch - GROUP,
        commitment.tree().outboard_size(),
        TOTAL * 2,
    );
    Ok(())
}
