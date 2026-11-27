use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use bao_tree::io::BaoContentItem;
use bao_tree::io::fsm::{ResponseDecoder, ResponseDecoderNext, encode_ranges_validated};
use bao_tree::io::outboard::{PreOrderMemOutboard, PreOrderOutboard};
use bao_tree::io::sync::CreateOutboard;
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use iroh::endpoint::Connection;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::bao_io::{TokioFileSliceReader, TokioStreamReader, TokioStreamWriter};
use crate::{peak_rss_kib, process_cpu_ms};

/// BlockSize::from_chunk_log(4) = 16 KiB chunk groups (same geometry as iroh-blobs).
pub const BAO_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(4);

#[derive(Debug, Clone, Serialize)]
pub struct BenchResult {
    pub approach: String,
    pub payload_bytes: u64,
    pub prep_ms: u64,
    pub ttfb_ms: u64,
    pub e2e_ms: u64,
    pub throughput_mib_s: f64,
    pub sender_disk_read_amp: f64,
    pub receiver_disk_write_amp: f64,
    pub resume_50pct_ms: Option<u64>,
    pub peak_rss_kib: Option<u64>,
    pub cpu_delta_ms: Option<u64>,
}

/// Measure `bao-tree 0.17` verified streaming (pre-hashed outboard) over a raw Iroh QUIC stream,
/// plus a 50%-interrupted resume transfer.
pub async fn bench_bao_tree(
    sender_conn: &Connection,
    receiver_conn: &Connection,
    src_path: &Path,
    dst_path: &Path,
    payload_bytes: u64,
) -> Result<BenchResult> {
    let cpu0 = process_cpu_ms();
    let t0 = Instant::now();

    // 1. Preparation: compute BLAKE3 bao-tree pre-order outboard (1x read of source).
    let src_bytes_file = std::fs::File::open(src_path).context("open src for outboard")?;
    let outboard = tokio::task::spawn_blocking(move || -> Result<PreOrderMemOutboard<Vec<u8>>> {
        let pre = PreOrderOutboard::<Vec<u8>>::create(src_bytes_file, BAO_BLOCK_SIZE)?;
        Ok(PreOrderMemOutboard {
            root: pre.root,
            tree: pre.tree,
            data: pre.data,
        })
    })
    .await??;
    let root_hash = outboard.root;
    let prep_ms = t0.elapsed().as_millis() as u64;

    // 2. Full verified stream over Iroh QUIC stream (2nd read of source -> 2.0x sender read amp).
    let ttfb_us = Arc::new(AtomicU64::new(0));
    let ttfb_ref = ttfb_us.clone();
    let ob_clone = outboard.clone();

    let (send_res, recv_res) = tokio::join!(
        async {
            let mut send = sender_conn.open_uni().await?;
            let reader = TokioFileSliceReader(tokio::fs::File::open(src_path).await?);
            let mut ob = ob_clone;
            let ranges = ChunkRanges::all();
            let mut writer = TokioStreamWriter(&mut send);
            encode_ranges_validated(reader, &mut ob, &ranges, &mut writer)
                .await
                .map_err(|e| anyhow::anyhow!("bao encode error: {e:?}"))?;
            send.finish()?;
            Result::<()>::Ok(())
        },
        async {
            let mut recv = receiver_conn.accept_uni().await?;
            let mut dst = tokio::fs::File::create(dst_path).await?;
            let tree = BaoTree::new(payload_bytes, BAO_BLOCK_SIZE);
            let mut dec = ResponseDecoder::new(
                root_hash,
                ChunkRanges::all(),
                tree,
                TokioStreamReader(&mut recv),
            );
            let mut got_first = false;
            while let ResponseDecoderNext::More((next_dec, item)) = dec.next().await {
                match item.map_err(|e| anyhow::anyhow!("bao decode error: {e:?}"))? {
                    BaoContentItem::Parent(_) => {}
                    BaoContentItem::Leaf(leaf) => {
                        if !got_first {
                            ttfb_ref.store(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                            got_first = true;
                        }
                        dst.write_all(&leaf.data).await?;
                    }
                }
                dec = next_dec;
            }
            dst.sync_data().await?;
            Result::<()>::Ok(())
        }
    );
    send_res?;
    recv_res?;
    let e2e_ms = t0.elapsed().as_millis() as u64;
    let ttfb_ms = ttfb_us.load(Ordering::Relaxed) / 1000;

    // 3. Measure 50% resume (request only second half of chunk range).
    let half_chunk = ChunkNum::chunks(payload_bytes / 2);
    let resume_ranges = ChunkRanges::from(half_chunk..);
    let t_resume = Instant::now();
    let (r_send, r_recv) = tokio::join!(
        async {
            let mut send = sender_conn.open_uni().await?;
            let reader = TokioFileSliceReader(tokio::fs::File::open(src_path).await?);
            let mut ob = outboard;
            let mut writer = TokioStreamWriter(&mut send);
            encode_ranges_validated(reader, &mut ob, &resume_ranges, &mut writer)
                .await
                .map_err(|e| anyhow::anyhow!("bao resume encode: {e:?}"))?;
            send.finish()?;
            Result::<()>::Ok(())
        },
        async {
            let mut recv = receiver_conn.accept_uni().await?;
            let mut dst = tokio::fs::OpenOptions::new().write(true).open(dst_path).await?;
            let tree = BaoTree::new(payload_bytes, BAO_BLOCK_SIZE);
            let mut dec = ResponseDecoder::new(
                root_hash,
                resume_ranges.clone(),
                tree,
                TokioStreamReader(&mut recv),
            );
            let mut resumed_bytes = 0u64;
            while let ResponseDecoderNext::More((next_dec, item)) = dec.next().await {
                if let BaoContentItem::Leaf(leaf) =
                    item.map_err(|e| anyhow::anyhow!("bao resume decode: {e:?}"))?
                {
                    dst.seek(std::io::SeekFrom::Start(leaf.offset)).await?;
                    dst.write_all(&leaf.data).await?;
                    resumed_bytes += leaf.data.len() as u64;
                }
                dec = next_dec;
            }
            dst.sync_data().await?;
            if resumed_bytes > payload_bytes / 2 + 65536 {
                bail!("resume transferred too many bytes: {resumed_bytes}");
            }
            Result::<()>::Ok(())
        }
    );
    r_send?;
    r_recv?;
    let resume_50pct_ms = Some(t_resume.elapsed().as_millis() as u64);

    let secs = (e2e_ms.max(1) as f64) / 1000.0;
    let mib = (payload_bytes as f64) / (1024.0 * 1024.0);
    let cpu1 = process_cpu_ms();
    Ok(BenchResult {
        approach: "bao-tree-0.17 (pre-hashed outboard + raw Iroh QUIC)".into(),
        payload_bytes,
        prep_ms,
        ttfb_ms,
        e2e_ms,
        throughput_mib_s: (mib / secs * 100.0).round() / 100.0,
        sender_disk_read_amp: 2.0,
        receiver_disk_write_amp: 1.0,
        resume_50pct_ms,
        peak_rss_kib: peak_rss_kib(),
        cpu_delta_ms: cpu0.zip(cpu1).map(|(a, b)| b.saturating_sub(a)),
    })
}

/// Baseline: single-pass 1 MiB chunked BLAKE3 streaming (1.0x sender read, near-zero prep latency).
pub async fn bench_custom_chunked(
    sender_conn: &Connection,
    receiver_conn: &Connection,
    src_path: &Path,
    dst_path: &Path,
    payload_bytes: u64,
) -> Result<BenchResult> {
    const CHUNK_SIZE: usize = 1024 * 1024;
    let cpu0 = process_cpu_ms();
    let t0 = Instant::now();
    let prep_ms = 0u64;
    let ttfb_us = Arc::new(AtomicU64::new(0));
    let ttfb_ref = ttfb_us.clone();

    let (send_res, recv_res) = tokio::join!(
        async {
            let mut send = sender_conn.open_uni().await?;
            let mut f = tokio::fs::File::open(src_path).await?;
            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut full_hasher = blake3::Hasher::new();
            loop {
                let n = f.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let chunk_hash = blake3::hash(&buf[..n]);
                full_hasher.update(&buf[..n]);
                send.write_all(&(n as u32).to_be_bytes()).await?;
                send.write_all(chunk_hash.as_bytes()).await?;
                send.write_all(&buf[..n]).await?;
            }
            send.write_all(&0u32.to_be_bytes()).await?;
            send.write_all(full_hasher.finalize().as_bytes()).await?;
            send.finish()?;
            Result::<()>::Ok(())
        },
        async {
            let mut recv = receiver_conn.accept_uni().await?;
            let mut dst = tokio::fs::File::create(dst_path).await?;
            let mut full_hasher = blake3::Hasher::new();
            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut got_first = false;
            loop {
                let mut len_b = [0u8; 4];
                recv.read_exact(&mut len_b).await?;
                let n = u32::from_be_bytes(len_b) as usize;
                if n == 0 {
                    let mut root = [0u8; 32];
                    recv.read_exact(&mut root).await?;
                    if full_hasher.finalize().as_bytes() != &root {
                        bail!("root hash mismatch");
                    }
                    break;
                }
                if n > CHUNK_SIZE {
                    bail!("oversized chunk: {n}");
                }
                let mut expected = [0u8; 32];
                recv.read_exact(&mut expected).await?;
                recv.read_exact(&mut buf[..n]).await?;
                if blake3::hash(&buf[..n]).as_bytes() != &expected {
                    bail!("chunk hash mismatch");
                }
                if !got_first {
                    ttfb_ref.store(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                    got_first = true;
                }
                full_hasher.update(&buf[..n]);
                dst.write_all(&buf[..n]).await?;
            }
            dst.sync_data().await?;
            Result::<()>::Ok(())
        }
    );
    send_res?;
    recv_res?;
    let e2e_ms = t0.elapsed().as_millis() as u64;
    let secs = (e2e_ms.max(1) as f64) / 1000.0;
    let mib = (payload_bytes as f64) / (1024.0 * 1024.0);
    let cpu1 = process_cpu_ms();
    Ok(BenchResult {
        approach: "custom-blake3-1MiB (single-pass + raw Iroh QUIC)".into(),
        payload_bytes,
        prep_ms,
        ttfb_ms: ttfb_us.load(Ordering::Relaxed) / 1000,
        e2e_ms,
        throughput_mib_s: (mib / secs * 100.0).round() / 100.0,
        sender_disk_read_amp: 1.0,
        receiver_disk_write_amp: 1.0,
        resume_50pct_ms: None,
        peak_rss_kib: peak_rss_kib(),
        cpu_delta_ms: cpu0.zip(cpu1).map(|(a, b)| b.saturating_sub(a)),
    })
}
