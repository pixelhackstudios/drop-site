mod benchmark;
mod repeated;

use bao_tree::blake3;
use spike_transfer_resume::{Commitment, Result, Stage, chunks, range_bytes, transfer};
use std::{env, fs::File, path::Path, process};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [command] if command == "bench" => benchmark::run(),
        [command, root, workload, strategy] if command == "folder" => {
            benchmark::folder(Path::new(root), workload, strategy)
        }
        [command, root, batch] if command == "repeated" => {
            repeated::run(Path::new(root), batch.parse()?)
        }
        [command, root, size, hash] if command == "recover" => {
            let stage = Stage::new(Path::new(root));
            let expected = Commitment {
                bytes: size.parse()?,
                root: blake3::Hash::from_hex(hash)?,
            };
            let prefix = stage.prefix(expected)?;
            let reusable = stage.reusable(expected, &chunks(0..prefix))?;
            println!("{} {}", prefix, range_bytes(&reusable, expected.bytes));
            Ok(())
        }
        [command, root, source, board, size, hash, end, fault] if command == "checkpoint" => {
            let stage = Stage::new(Path::new(root));
            let expected = Commitment {
                bytes: size.parse()?,
                root: blake3::Hash::from_hex(hash)?,
            };
            let end = end.parse()?;
            transfer(
                Path::new(source),
                File::open(board)?,
                &stage,
                expected,
                &chunks(stage.prefix(expected)?..end),
            )?;
            stage.save(end, |boundary| {
                if boundary == fault {
                    process::exit(73);
                }
            })
        }
        _ => Err("expected bench or a benchmark/test subprocess command".into()),
    }
}
