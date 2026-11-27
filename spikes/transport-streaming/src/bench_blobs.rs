use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result};
use iroh::protocol::Router;
use iroh_blobs::api::blobs::{AddPathOptions, ExportMode, ExportOptions, ImportMode};
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::{BlobFormat, BlobsProtocol};
use n0_future::StreamExt;

use crate::bench_bao::BenchResult;
use crate::iroh_lan::{bind_lan_only_endpoint, endpoint_addr_from_ticket, make_connection_ticket};
use crate::{peak_rss_kib, process_cpu_ms};

/// Benchmark `iroh-blobs 0.103.1` (`FsStore` + `BlobsProtocol` + `Router`) end-to-end:
/// import (TryReference), remote fetch over LAN-only Iroh endpoint, and export to destination file.
pub async fn bench_iroh_blobs(
    src_path: &Path,
    dst_path: &Path,
    payload_bytes: u64,
) -> Result<BenchResult> {
    let cpu0 = process_cpu_ms();
    let provider_dir = tempfile::tempdir()?;
    let receiver_dir = tempfile::tempdir()?;

    let provider_ep = bind_lan_only_endpoint(false, vec![iroh_blobs::ALPN.to_vec()]).await?;
    let receiver_ep = bind_lan_only_endpoint(false, vec![iroh_blobs::ALPN.to_vec()]).await?;

    let provider_store = FsStore::load(provider_dir.path()).await?;
    let receiver_store = FsStore::load(receiver_dir.path()).await?;

    let blobs_proto = BlobsProtocol::new(&provider_store, None);
    let router = Router::builder(provider_ep.clone())
        .accept(iroh_blobs::ALPN, blobs_proto)
        .spawn();

    let ticket = make_connection_ticket(&provider_ep)?;
    let remote_addr = endpoint_addr_from_ticket(&ticket)?;

    let t0 = Instant::now();
    // 1. Preparation: import into FsStore using TryReference (avoids copying source if possible, still hashes full file).
    let tag = provider_store
        .blobs()
        .add_path_with_opts(AddPathOptions {
            path: src_path.to_path_buf(),
            mode: ImportMode::TryReference,
            format: BlobFormat::Raw,
        })
        .await
        .context("iroh-blobs add_path")?;
    let prep_ms = t0.elapsed().as_millis() as u64;

    // 2. Fetch over Iroh QUIC connection into receiver FsStore.
    let conn = receiver_ep
        .connect(remote_addr, iroh_blobs::ALPN)
        .await
        .context("connect iroh-blobs provider")?;
    let mut ttfb_ms = 0u64;
    let mut progress = receiver_store
        .remote()
        .fetch(conn, tag.hash_and_format())
        .stream();
    while let Some(item) = progress.next().await {
        match item {
            iroh_blobs::api::remote::GetProgressItem::Progress(n) if n > 0 && ttfb_ms == 0 => {
                ttfb_ms = t0.elapsed().as_millis() as u64;
            }
            iroh_blobs::api::remote::GetProgressItem::Error(e) => {
                anyhow::bail!("iroh-blobs fetch error: {e}");
            }
            _ => {}
        }
    }

    // 3. Export out of receiver FsStore to the final user destination path.
    receiver_store
        .blobs()
        .export_with_opts(ExportOptions {
            hash: tag.hash,
            target: dst_path.to_path_buf(),
            mode: ExportMode::TryReference,
        })
        .await
        .context("iroh-blobs export")?;

    let e2e_ms = t0.elapsed().as_millis() as u64;
    router.shutdown().await?;
    receiver_store.shutdown().await?;
    receiver_ep.close().await;

    let secs = (e2e_ms.max(1) as f64) / 1000.0;
    let mib = (payload_bytes as f64) / (1024.0 * 1024.0);
    let cpu1 = process_cpu_ms();

    Ok(BenchResult {
        approach: "iroh-blobs-0.103.1 (FsStore + TryReference + export)".into(),
        payload_bytes,
        prep_ms,
        ttfb_ms,
        e2e_ms,
        throughput_mib_s: (mib / secs * 100.0).round() / 100.0,
        sender_disk_read_amp: 2.0,
        receiver_disk_write_amp: 2.0, // writes into FsStore, then export copy/reflink to target
        resume_50pct_ms: None,
        peak_rss_kib: peak_rss_kib(),
        cpu_delta_ms: cpu0.zip(cpu1).map(|(a, b)| b.saturating_sub(a)),
    })
}
