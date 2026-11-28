use positioned_io::WriteAt;
use spike_transfer_resume::{
    GROUP, MIB, Result, Stage, canonical_ranges, chunks, prepare, range_bytes, transfer,
    write_fixture,
};
use std::{
    fs::{File, OpenOptions},
    time::Instant,
};

#[test]
fn measure_fragmentation_and_cap_recovery() -> Result<()> {
    let work = tempfile::tempdir()?;
    let source = work.path().join("source");
    let board = work.path().join("sender-proof");
    let bytes = 4 * MIB;
    write_fixture(&source, bytes, 71)?;
    let commitment = prepare(&source, File::create(&board)?)?;
    for limit in [16, 32, 64] {
        let stage = Stage::new(&work.path().join(format!("case-{limit}")));
        stage.create(commitment)?;
        let spans: Vec<_> = (0..limit as u64)
            .map(|i| (2 * i * GROUP)..((2 * i + 1) * GROUP))
            .collect();
        let ranges = canonical_ranges(&spans, bytes, limit)?;
        let started = Instant::now();
        let sent = transfer(&source, File::open(&board)?, &stage, commitment, &ranges)?;
        let transfer_us = started.elapsed().as_micros();
        let started = Instant::now();
        let reusable = stage.reusable(commitment, &ranges)?;
        let recovery_us = started.elapsed().as_micros();
        let accepted = limit.min(31);
        assert_eq!(reusable.iter().count(), accepted);
        assert_eq!(range_bytes(&reusable, bytes), accepted as u64 * GROUP);
        assert_eq!(sent.payload, limit as u64 * GROUP);
        println!(
            "fragmented intervals={limit} reusable={accepted} payload={} bao_proof={} transfer_us={transfer_us} recovery_us={recovery_us}",
            sent.payload, sent.proof
        );
    }

    // Recovery from an ordinary prefix can discover fragmentation on its own.
    let stage = Stage::new(&work.path().join("damaged"));
    stage.create(commitment)?;
    let all = chunks(0..bytes);
    transfer(&source, File::open(&board)?, &stage, commitment, &all)?;
    stage.save(bytes, |_| {})?;
    let mut payload = OpenOptions::new().write(true).open(stage.path("payload"))?;
    for group in (1..128).step_by(2) {
        payload.write_all_at(group * GROUP, &[0; 64])?;
    }
    let verified_prefix = stage.prefix(commitment)?;
    let recovered = stage.reusable(commitment, &chunks(0..verified_prefix))?;
    assert_eq!(recovered.iter().count(), 31);
    assert_eq!(range_bytes(&recovered, bytes), 31 * GROUP);
    Ok(())
}
