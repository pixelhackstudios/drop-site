use bao_tree::{
    BaoTree, BlockSize, ChunkNum, ChunkRanges, blake3,
    io::{
        outboard::PreOrderOutboard,
        sync::{CreateOutboard, decode_ranges, encode_ranges_validated, valid_ranges},
    },
};
use positioned_io::ReadAt;
use std::{
    cell::Cell,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Cursor, Read, Write},
    ops::Range,
    path::{Path, PathBuf},
    sync::Mutex,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const MIB: u64 = 1024 * 1024;
pub const GROUP: u64 = 16 * 1024;
const BLOCK: BlockSize = BlockSize::from_chunk_log(4);
pub const MAX_BATCH: u64 = 16 * MIB;
const MAX_REUSABLE_INTERVALS: usize = 31;

#[derive(Clone, Copy)]
pub struct Commitment {
    pub bytes: u64,
    pub root: blake3::Hash,
}

impl Commitment {
    pub fn tree(self) -> BaoTree {
        BaoTree::new(self.bytes, BLOCK)
    }
}

pub fn prepare(source: &Path, board: File) -> Result<Commitment> {
    prepare_with_progress(source, board, |_| true)
}

pub fn prepare_with_progress(
    source: &Path,
    board: File,
    keep_going: impl FnMut(u64) -> bool,
) -> Result<Commitment> {
    let source = File::open(source)?;
    let bytes = source.metadata()?.len();
    let mut outboard = PreOrderOutboard {
        tree: BaoTree::new(bytes, BLOCK),
        data: board,
        root: blake3::hash(&[]),
    };
    outboard.init_from(ProgressReader {
        inner: BufReader::with_capacity(256 * 1024, source),
        bytes: 0,
        keep_going,
    })?;
    Ok(Commitment {
        bytes,
        root: outboard.root,
    })
}

struct ProgressReader<F> {
    inner: BufReader<File>,
    bytes: u64,
    keep_going: F,
}

impl<F: FnMut(u64) -> bool> Read for ProgressReader<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !(self.keep_going)(self.bytes) {
            // Read::read_exact retries Interrupted, so use an explicit abort.
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "preparation cancelled",
            ));
        }
        let read = self.inner.read(buf)?;
        self.bytes += read as u64;
        Ok(read)
    }
}

pub fn sparse_file(path: &Path, size: u64) -> io::Result<File> {
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)?;
    file.set_len(size)?;
    Ok(file)
}

#[derive(Clone)]
pub struct Stage(PathBuf);

impl Stage {
    pub fn new(path: &Path) -> Self {
        Self(path.to_path_buf())
    }

    pub fn create(&self, expected: Commitment) -> Result<()> {
        fs::create_dir(&self.0)?;
        sparse_file(&self.path("payload"), expected.bytes)?;
        sparse_file(&self.path("proof"), expected.tree().outboard_size())?;
        Ok(())
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn prefix(&self, expected: Commitment) -> Result<u64> {
        let mut encoded = [0u8; 8];
        let file = match File::open(self.path("checkpoint")) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        if file.metadata()?.len() != 8 {
            return Err("wrong checkpoint length".into());
        }
        file.read_exact_at(0, &mut encoded)?;
        let prefix = u64::from_le_bytes(encoded);
        if prefix > expected.bytes || (prefix != expected.bytes && !prefix.is_multiple_of(GROUP)) {
            return Err("invalid checkpoint prefix".into());
        }
        Ok(prefix)
    }

    pub fn save(&self, prefix: u64, stop: impl Fn(&str)) -> Result<()> {
        stop("before-payload-flush");
        writable(&self.path("payload"))?.sync_data()?;
        stop("after-payload-flush");
        writable(&self.path("proof"))?.sync_all()?;
        stop("after-proof-flush");
        let mut tmp = File::create(self.path("checkpoint.tmp"))?;
        tmp.write_all(&prefix.to_le_bytes())?;
        tmp.sync_all()?;
        drop(tmp);
        stop("after-temp-flush");
        fs::rename(self.path("checkpoint.tmp"), self.path("checkpoint"))?;
        stop("after-replace");
        File::open(&self.0)?.sync_all()?;
        stop("after-directory-sync");
        Ok(())
    }

    pub fn reusable(&self, expected: Commitment, requested: &ChunkRanges) -> Result<ChunkRanges> {
        let proof = File::open(self.path("proof"))?;
        if proof.metadata()?.len() != expected.tree().outboard_size() {
            return Err("wrong proof length".into());
        }
        let mut result = ChunkRanges::empty();
        for span in valid_ranges(
            outboard(expected, proof),
            File::open(self.path("payload"))?,
            requested,
        ) {
            let mut verified = ChunkRanges::from(span?);
            verified.intersection_with(requested);
            let mut candidate = result.clone();
            candidate.union_with(&verified);
            if candidate.iter().count() > MAX_REUSABLE_INTERVALS {
                break;
            }
            result = candidate;
        }
        Ok(result)
    }
}

fn writable(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).open(path)
}

fn outboard(expected: Commitment, data: File) -> PreOrderOutboard<File> {
    PreOrderOutboard {
        root: expected.root,
        tree: expected.tree(),
        data,
    }
}

pub fn chunks(bytes: Range<u64>) -> ChunkRanges {
    ChunkRanges::from(ChunkNum::full_chunks(bytes.start)..ChunkNum::chunks(bytes.end))
}

/// Convert a normalized, bounded byte-range proposal to Bao chunks.
pub fn canonical_ranges(
    proposal: &[Range<u64>],
    bytes: u64,
    max_intervals: usize,
) -> Result<ChunkRanges> {
    if proposal.len() > max_intervals {
        return Err("too many ranges".into());
    }
    let mut last_end = None;
    let mut ranges = ChunkRanges::empty();
    for span in proposal {
        if span.start >= span.end
            || span.end > bytes
            || !span.start.is_multiple_of(GROUP)
            || (span.end != bytes && !span.end.is_multiple_of(GROUP))
            || last_end.is_some_and(|end| end >= span.start)
        {
            return Err("noncanonical or out-of-bounds range".into());
        }
        ranges.union_with(&chunks(span.clone()));
        last_end = Some(span.end);
    }
    Ok(ranges)
}

pub fn range_bytes(ranges: &ChunkRanges, length: u64) -> u64 {
    ranges
        .boundaries()
        .chunks(2)
        .map(|bounds| {
            let start = bounds[0].0 * 1024;
            let end = bounds.get(1).map_or(length, |n| (n.0 * 1024).min(length));
            end.saturating_sub(start)
        })
        .sum()
}

#[derive(Default)]
pub struct Counters {
    pub payload: u64,
    pub proof: u64,
    pub source_reads: u64,
}

struct ReadCounter(File, Cell<u64>);

impl ReadAt for ReadCounter {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.0.read_at(offset, buf)?;
        self.1.set(self.1.get() + read as u64);
        Ok(read)
    }
}

pub fn transfer(
    source: &Path,
    board: File,
    stage: &Stage,
    expected: Commitment,
    requested: &ChunkRanges,
) -> Result<Counters> {
    let payload = range_bytes(requested, expected.bytes);
    if payload > MAX_BATCH {
        return Err("experimental buffer exceeded".into());
    }
    let source = ReadCounter(File::open(source)?, Cell::new(0));
    let mut frame = Vec::new();
    encode_ranges_validated(&source, outboard(expected, board), requested, &mut frame)?;
    let mut reader = Cursor::new(frame.as_slice());
    decode_ranges(
        &mut reader,
        requested,
        writable(&stage.path("payload"))?,
        outboard(expected, writable(&stage.path("proof"))?),
    )?;
    if reader.position() != frame.len() as u64 {
        return Err("Bao frame not consumed exactly".into());
    }
    Ok(Counters {
        payload,
        proof: frame.len() as u64 - payload,
        source_reads: source.1.get(),
    })
}

/// Exercise the ownership contract without claiming a production wire or trust implementation.
#[derive(Default)]
pub struct AttemptSlot(Mutex<Option<u64>>);

impl AttemptSlot {
    pub fn admit(&self, from_original_sender: bool, session: u64) -> bool {
        let mut active = self.0.lock().unwrap();
        if !from_original_sender || active.is_some() {
            return false;
        }
        *active = Some(session);
        true
    }

    pub fn accepts_data(&self, session: u64) -> bool {
        *self.0.lock().unwrap() == Some(session)
    }

    pub fn dispatch<T>(&self, session: u64, write: impl FnOnce() -> Result<T>) -> Result<T> {
        let active = self.0.lock().unwrap();
        if *active != Some(session) {
            return Err("data belongs to a superseded attempt".into());
        }
        write()
    }

    pub fn release(&self, session: u64) {
        let mut active = self.0.lock().unwrap();
        if *active == Some(session) {
            *active = None;
        }
    }
}

pub fn matching_commitments(sender: Option<Commitment>, receiver: Option<Commitment>) -> bool {
    matches!((sender, receiver), (Some(a), Some(b)) if a.root == b.root && a.bytes == b.bytes)
}

pub fn write_fixture(path: &Path, size: u64, seed: u64) -> io::Result<()> {
    let mut state = seed.max(1);
    let mut buffer = vec![0; 256 * 1024];
    let mut file = File::create(path)?;
    let mut remaining = size;
    while remaining != 0 {
        let bytes = remaining.min(buffer.len() as u64) as usize;
        for word in buffer[..bytes].chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            word.copy_from_slice(&state.to_le_bytes()[..word.len()]);
        }
        file.write_all(&buffer[..bytes])?;
        remaining -= bytes as u64;
    }
    file.sync_data()
}
