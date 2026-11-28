use bao_tree::blake3;
use spike_transfer_resume::{
    Commitment, Counters, MAX_BATCH, MIB, Result, Stage, chunks, prepare, range_bytes, transfer,
    write_fixture,
};
use std::{
    collections::VecDeque,
    env,
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

const CACHE: u64 = 2 * MIB;

pub fn run() -> Result<()> {
    let root = tempfile::tempdir_in("spikes/target")?;
    let exe = env::current_exe()?;
    for (label, count, size) in [("large", 4, 512 * MIB), ("small", 10_000, 1024)] {
        let fixture = root.path().join(label);
        fs::create_dir(&fixture)?;
        for index in 0..count {
            write_fixture(&file_at(&fixture, index), size, index + 1)?;
        }
        if label == "large" {
            cancellation_probe(&file_at(&fixture, 0))?;
        }
        for strategy in ["rebuild", "retained", "cache", "fresh"] {
            let status = Command::new(&exe)
                .arg("folder")
                .arg(&fixture)
                .args([label, strategy])
                .status()?;
            if !status.success() {
                return Err(format!("{label}/{strategy} exited {status}").into());
            }
        }
        fs::remove_dir_all(fixture)?;
    }
    for batch in [MIB, 4 * MIB, 16 * MIB] {
        let status = Command::new(&exe)
            .arg("repeated")
            .arg(root.path())
            .arg(batch.to_string())
            .status()?;
        if !status.success() {
            return Err(format!("repeated/{batch} exited {status}").into());
        }
    }
    Ok(())
}

fn file_at(dir: &Path, index: u64) -> PathBuf {
    dir.join(index.to_string())
}

struct Catalog(BufReader<File>);

impl Catalog {
    fn next(&mut self) -> Result<Commitment> {
        let mut size = [0; 8];
        let mut root = [0; 32];
        self.0.read_exact(&mut size)?;
        self.0.read_exact(&mut root)?;
        Ok(Commitment {
            bytes: u64::from_le_bytes(size),
            root: blake3::Hash::from_bytes(root),
        })
    }
}

#[derive(Default)]
struct Report {
    reads: u64,
    proof: u64,
    payload: u64,
    first_payload_ms: Option<u128>,
}

impl Report {
    fn add(&mut self, info: Counters) {
        self.reads += info.source_reads;
        self.proof += info.proof;
        self.payload += info.payload;
    }
}

struct FolderTrial<'a> {
    fixture: &'a Path,
    output: PathBuf,
    boards: PathBuf,
    catalog: PathBuf,
    retry_boards: PathBuf,
    count: u64,
    size: u64,
    strategy: &'a str,
}

impl<'a> FolderTrial<'a> {
    fn prepare(&self) -> Result<u64> {
        let mut catalog = BufWriter::with_capacity(64 * 1024, File::create(&self.catalog)?);
        let mut retained = 0;
        let mut cached = VecDeque::new();
        for index in 0..self.count {
            let path = file_at(self.fixture, index);
            let board = tempfile::NamedTempFile::new_in(&self.boards)?;
            let commitment = prepare(&path, board.reopen()?)?;
            catalog.write_all(&commitment.bytes.to_le_bytes())?;
            catalog.write_all(commitment.root.as_bytes())?;
            let len = board.as_file().metadata()?.len();
            if len == 0 || self.strategy == "rebuild" || self.strategy == "fresh" {
                continue;
            }
            if self.strategy == "cache" {
                if len > CACHE {
                    continue;
                }
                while retained + len > CACHE {
                    let (old_index, old_size) =
                        cached.pop_front().ok_or("cache accounting mismatch")?;
                    fs::remove_file(file_at(&self.boards, old_index))?;
                    retained -= old_size;
                }
            }
            board.as_file().sync_all()?;
            board.persist(file_at(&self.boards, index))?;
            retained += len;
            if self.strategy == "cache" {
                cached.push_back((index, len));
            }
        }
        catalog.flush()?;
        catalog.get_ref().sync_all()?;
        File::open(&self.boards)?.sync_all()?;
        File::open(self.catalog.parent().ok_or("missing catalog parent")?)?.sync_all()?;
        Ok(retained)
    }

    fn send(&self, requested_start: u64, requested_end: u64, started: Instant) -> Result<Report> {
        let mut report = Report::default();
        let mut catalog = Catalog(BufReader::new(File::open(&self.catalog)?));
        for index in 0..self.count {
            let commitment = catalog.next()?;
            let start = requested_start
                .saturating_sub(index * self.size)
                .min(self.size);
            let end = requested_end
                .saturating_sub(index * self.size)
                .min(self.size);
            if start == end {
                continue;
            }
            let source = file_at(self.fixture, index);
            let stored = file_at(&self.boards, index);
            let previous = if stored.is_file() {
                stored
            } else {
                file_at(&self.retry_boards, index)
            };
            let board = match File::open(previous) {
                Ok(board) => board,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if commitment.tree().outboard_size() == 0 {
                        tempfile::tempfile_in(&self.boards)?
                    } else {
                        let board = tempfile::NamedTempFile::new_in(&self.boards)?;
                        let rebuilt = prepare(&source, board.reopen()?)?;
                        if rebuilt.root != commitment.root || rebuilt.bytes != commitment.bytes {
                            return Err("source differs from catalog".into());
                        }
                        report.reads += rebuilt.bytes;
                        board.into_file()
                    }
                }
                Err(error) => return Err(error.into()),
            };
            let stage = Stage::new(&file_at(&self.output, index));
            if start == 0 {
                stage.create(commitment)?;
            }
            let mut offset = start;
            while offset < end {
                let next = (offset + MAX_BATCH).min(end);
                report
                    .first_payload_ms
                    .get_or_insert_with(|| started.elapsed().as_millis());
                report.add(transfer(
                    &source,
                    board.try_clone()?,
                    &stage,
                    commitment,
                    &chunks(offset..next),
                )?);
                offset = next;
            }
            // Outboard comparison shares the same per-file synchronization boundary.
            stage.save(end, |_| {})?;
        }
        Ok(report)
    }

    fn revalidate_source(&self, cut: u64) -> Result<u64> {
        let mut catalog = Catalog(BufReader::new(File::open(&self.catalog)?));
        let mut source_reads = 0;
        for index in 0..self.count {
            let expected = catalog.next()?;
            let source = file_at(self.fixture, index);
            if fs::metadata(&source)?.len() != expected.bytes {
                return Err("source length differs from catalog".into());
            }
            let needs_outboard = cut < (index + 1) * self.size
                && expected.tree().outboard_size() != 0
                && !file_at(&self.boards, index).exists();
            let actual = if needs_outboard {
                let board = File::create(file_at(&self.retry_boards, index))?;
                prepare(&source, board)?.root
            } else {
                let mut hasher = blake3::Hasher::new();
                hasher.update_reader(File::open(&source)?)?;
                hasher.finalize()
            };
            if actual != expected.root {
                return Err("source content differs from catalog".into());
            }
            source_reads += expected.bytes;
        }
        Ok(source_reads)
    }

    fn verify_prefix(&self, prefix: u64) -> Result<()> {
        let mut catalog = Catalog(BufReader::new(File::open(&self.catalog)?));
        for index in 0..self.count {
            let commitment = catalog.next()?;
            let end = prefix.saturating_sub(index * self.size).min(self.size);
            if end == 0 {
                break;
            }
            let stage = Stage::new(&file_at(&self.output, index));
            let verified = stage.reusable(commitment, &chunks(0..end))?;
            if range_bytes(&verified, commitment.bytes) != end {
                return Err("retained tree does not match commitment".into());
            }
        }
        Ok(())
    }
}

pub fn folder(fixture: &Path, workload: &str, strategy: &str) -> Result<()> {
    let (count, size) = match workload {
        "large" => (4, 512 * MIB),
        "small" => (10_000, 1024),
        _ => return Err("unknown workload".into()),
    };
    let work = tempfile::tempdir_in(fixture.parent().ok_or("missing fixture parent")?)?;
    let trial = FolderTrial {
        fixture,
        output: work.path().join("output"),
        boards: work.path().join("boards"),
        catalog: work.path().join("roots"),
        retry_boards: work.path().join("retry-boards"),
        count,
        size,
        strategy,
    };
    fs::create_dir(&trial.output)?;
    fs::create_dir(&trial.boards)?;
    fs::create_dir(&trial.retry_boards)?;
    let total = count * size;
    let cut = if strategy == "fresh" {
        total
    } else {
        let unit = if workload == "large" { 16 * 1024 } else { size };
        total * 95 / 100 / unit * unit
    };

    let before_io = linux_io();
    let started = Instant::now();
    let retained = trial.prepare()?;
    let prep_ms = started.elapsed().as_millis();
    let first = trial.send(0, cut, started)?;
    let first_attempt_ms = started.elapsed().as_millis();

    let retry_start = Instant::now();
    let mut retry_source_check_reads = 0;
    if cut != total {
        trial.verify_prefix(cut)?;
        retry_source_check_reads = trial.revalidate_source(cut)?;
    }
    let validate_ms = retry_start.elapsed().as_millis();
    let retry = trial.send(cut, total, retry_start)?;
    let retry_ms = retry_start.elapsed().as_millis();
    let after_io = linux_io();
    trial.verify_prefix(total)?;
    if first.payload + retry.payload != total {
        return Err("payload accounting mismatch".into());
    }
    println!(
        "folder workload={workload} strategy={strategy} prep_ms={prep_ms} first_payload_ms={} first_attempt_ms={first_attempt_ms} retry_validate_ms={validate_ms} retry_ms={retry_ms} retry_payload={} retry_proof={} retry_source_reads={} initial_source_reads={} initial_proof={} catalog_bytes={} retained_outboard_bytes={retained} peak_rss_kib={}",
        first.first_payload_ms.unwrap_or_default(),
        retry.payload,
        retry.proof,
        retry.reads + retry_source_check_reads,
        first.reads + total,
        first.proof,
        fs::metadata(&trial.catalog)?.len(),
        linux_rss(),
    );
    if let (Some((read_before, write_before)), Some((read_after, write_after))) =
        (before_io, after_io)
    {
        println!(
            "folder_io workload={workload} strategy={strategy} kernel_read_bytes={} kernel_write_bytes={}",
            read_after - read_before,
            write_after - write_before
        );
    }
    Ok(())
}

fn linux_rss() -> String {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix("VmHWM:")?
                    .split_whitespace()
                    .next()
                    .map(str::to_owned)
            })
        })
        .unwrap_or_else(|| "unavailable".into())
}

fn linux_io() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/self/io").ok()?;
    let get = |key| {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.trim().parse().ok())
    };
    Some((get("read_bytes:")?, get("write_bytes:")?))
}

fn cancellation_probe(source: &Path) -> Result<()> {
    let mut signal_at = None;
    let started = Instant::now();
    let result =
        spike_transfer_resume::prepare_with_progress(source, tempfile::tempfile()?, |hashed| {
            if hashed >= 16 * MIB {
                signal_at = Some(Instant::now());
                return false;
            }
            true
        });
    let signal_at = signal_at.ok_or("preparation completed without reaching cancellation probe")?;
    let reason = result
        .err()
        .ok_or("cooperative preparation ignored cancellation")?;
    if reason
        .downcast_ref::<std::io::Error>()
        .map(std::io::Error::kind)
        != Some(std::io::ErrorKind::ConnectionAborted)
    {
        return Err(reason);
    }
    println!(
        "prep_cancel hash_trigger_bytes={} elapsed_to_signal_us={} signal_to_return_us={}",
        16 * MIB,
        signal_at.duration_since(started).as_micros(),
        signal_at.elapsed().as_micros()
    );
    Ok(())
}
