// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-write deterministic streaming archive upload (`tar --sort=name | rclone rcat`).
//!
//! Avoids writing massive temporary tarballs onto local staging disks while
//! computing canonical SHA-256 digests on the fly and publishing `SHA256SUMS`.

use crate::bundle::load_manifest_only;
use anyhow::{Context, Result, bail};
use clap::Args as ClapArgs;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Path to an existing `onix-transfer-bundle-v1` directory
    #[arg(long)]
    pub bundle: PathBuf,

    /// Optional raw encrypted iOS backup directory to archive alongside `bundle.tar`
    #[arg(long)]
    pub raw_backup: Option<PathBuf>,

    /// Destination rclone remote path (e.g. `gdrive-vault:archives/iphone-2026-11-29`)
    #[arg(long)]
    pub remote: String,

    /// Rclone executable or wrapper name (e.g. `rclone-gdrive-vault` or `rclone`)
    #[arg(long, default_value = "rclone")]
    pub rclone_bin: String,

    /// Optional rclone bandwidth limit (e.g. `40M`) to keep external USB/NVMe bridges cool
    #[arg(long)]
    pub bwlimit: Option<String>,

    /// Drive upload chunk size passed to rclone (e.g. `64M`)
    #[arg(long, default_value = "64M")]
    pub drive_chunk_size: String,

    /// Exclude one or more relative paths inside `bundle/` from `bundle.tar` (repeatable)
    #[arg(long)]
    pub exclude: Vec<String>,

    /// Optional extra standalone file(s) to upload directly alongside the tarballs (`remote_name=local_path`)
    #[arg(long)]
    pub extra_file: Vec<String>,

    /// Print planned archive streams without uploading
    #[arg(long)]
    pub dry_run: bool,

    /// Emit machine-readable JSON receipt
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct ArchiveItemReceipt {
    remote_name: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct ArchiveReceipt {
    schema: String,
    bundle_digest: String,
    remote: String,
    dry_run: bool,
    items: Vec<ArchiveItemReceipt>,
}

pub fn run(args: Args) -> Result<()> {
    let manifest_path = args.bundle.join("manifest.json");
    let manifest = load_manifest_only(&manifest_path)?;

    let mut extra_pairs: Vec<(String, PathBuf)> = Vec::new();
    for spec in &args.extra_file {
        let Some((name, path)) = spec.split_once('=') else {
            bail!("--extra-file must have format `remote_name=/path/to/file`, got `{spec}`");
        };
        if name.is_empty() || name.contains('/') || name.contains("..") {
            bail!("invalid remote_name `{name}` in --extra-file");
        }
        extra_pairs.push((name.to_string(), PathBuf::from(path)));
    }

    if args.dry_run {
        let mut items = vec![
            ArchiveItemReceipt {
                remote_name: "bundle-manifest.json".to_string(),
                size_bytes: std::fs::metadata(&manifest_path)?.len(),
                sha256: "dry-run".to_string(),
            },
            ArchiveItemReceipt {
                remote_name: "bundle.tar".to_string(),
                size_bytes: 0,
                sha256: "dry-run".to_string(),
            },
        ];
        if args.raw_backup.is_some() {
            items.push(ArchiveItemReceipt {
                remote_name: "raw-backup.tar".to_string(),
                size_bytes: 0,
                sha256: "dry-run".to_string(),
            });
        }
        for (name, p) in &extra_pairs {
            items.push(ArchiveItemReceipt {
                remote_name: name.clone(),
                size_bytes: std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
                sha256: "dry-run".to_string(),
            });
        }
        let receipt = ArchiveReceipt {
            schema: "onix-transfer-archive-v1".to_string(),
            bundle_digest: manifest.bundle_digest,
            remote: args.remote,
            dry_run: true,
            items,
        };
        if args.json {
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        } else {
            println!("Archive dry-run -> {} ({} items)", receipt.remote, receipt.items.len());
        }
        return Ok(());
    }

    let remote_base = args.remote.trim_end_matches('/');
    let mut items = Vec::new();

    // 1. Upload bundle-manifest.json
    let manifest_item = upload_single_file(
        &args.rclone_bin,
        &manifest_path,
        &format!("{remote_base}/bundle-manifest.json"),
        "bundle-manifest.json",
        args.bwlimit.as_deref(),
        &args.drive_chunk_size,
    )?;
    items.push(manifest_item);

    // 2. Stream bundle.tar directly via tar | rclone rcat
    let bundle_parent = args
        .bundle
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let bundle_name = args
        .bundle
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("invalid bundle path {}", args.bundle.display()))?
        .to_string_lossy()
        .to_string();
    let bundle_excludes: Vec<String> = args
        .exclude
        .iter()
        .map(|e| format!("{bundle_name}/{}", e.trim_start_matches('/')))
        .collect();
    let bundle_tar_item = stream_tar_to_rclone(
        &args.rclone_bin,
        &bundle_parent,
        &bundle_name,
        &bundle_excludes,
        &format!("{remote_base}/bundle.tar"),
        "bundle.tar",
        args.bwlimit.as_deref(),
        &args.drive_chunk_size,
    )?;
    items.push(bundle_tar_item);

    // 3. Optional extra standalone files (e.g. regenerated messages.ndjson)
    for (remote_name, local_path) in &extra_pairs {
        let item = upload_single_file(
            &args.rclone_bin,
            local_path,
            &format!("{remote_base}/{remote_name}"),
            remote_name,
            args.bwlimit.as_deref(),
            &args.drive_chunk_size,
        )?;
        items.push(item);
    }

    // 4. Optional raw encrypted iOS backup stream
    if let Some(raw_dir) = &args.raw_backup {
        let raw_parent = raw_dir
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let raw_name = raw_dir
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid raw_backup path {}", raw_dir.display()))?
            .to_string_lossy()
            .to_string();
        let raw_item = stream_tar_to_rclone(
            &args.rclone_bin,
            &raw_parent,
            &raw_name,
            &[],
            &format!("{remote_base}/raw-backup.tar"),
            "raw-backup.tar",
            args.bwlimit.as_deref(),
            &args.drive_chunk_size,
        )?;
        items.push(raw_item);
    }

    // 5. Publish deterministic SHA256SUMS
    let mut sums = String::new();
    for item in &items {
        sums.push_str(&format!("{}  {}\n", item.sha256, item.remote_name));
    }
    let mut tmp = tempfile::NamedTempFile::new()?;
    tmp.write_all(sums.as_bytes())?;
    tmp.flush()?;
    let _ = upload_single_file(
        &args.rclone_bin,
        tmp.path(),
        &format!("{remote_base}/SHA256SUMS"),
        "SHA256SUMS",
        args.bwlimit.as_deref(),
        &args.drive_chunk_size,
    )?;

    let receipt = ArchiveReceipt {
        schema: "onix-transfer-archive-v1".to_string(),
        bundle_digest: manifest.bundle_digest,
        remote: args.remote,
        dry_run: false,
        items,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&receipt)?);
    } else {
        println!("Archive uploaded to {}:", receipt.remote);
        for item in &receipt.items {
            println!("  {}  {} ({} bytes)", item.sha256, item.remote_name, item.size_bytes);
        }
    }
    Ok(())
}

fn upload_single_file(
    rclone_bin: &str,
    local_path: &Path,
    remote_dst: &str,
    remote_name: &str,
    bwlimit: Option<&str>,
    drive_chunk_size: &str,
) -> Result<ArchiveItemReceipt> {
    let mut f = std::fs::File::open(local_path)
        .with_context(|| format!("failed to open {}", local_path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut size_bytes = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size_bytes += n as u64;
    }
    let sha256 = hex::encode(hasher.finalize());

    let mut cmd = Command::new(rclone_bin);
    cmd.arg("copyto")
        .arg(local_path)
        .arg(remote_dst)
        .arg("--drive-chunk-size")
        .arg(drive_chunk_size);
    if let Some(bw) = bwlimit {
        cmd.arg("--bwlimit").arg(bw);
    }
    let status = cmd
        .status()
        .with_context(|| format!("failed to invoke `{rclone_bin} copyto`"))?;
    if !status.success() {
        bail!("`{rclone_bin} copyto` failed for {remote_name} (status {status})");
    }

    Ok(ArchiveItemReceipt {
        remote_name: remote_name.to_string(),
        size_bytes,
        sha256,
    })
}

#[allow(clippy::too_many_arguments)]
fn stream_tar_to_rclone(
    rclone_bin: &str,
    parent_dir: &Path,
    entry_name: &str,
    excludes: &[String],
    remote_dst: &str,
    remote_name: &str,
    bwlimit: Option<&str>,
    drive_chunk_size: &str,
) -> Result<ArchiveItemReceipt> {
    let mut tar_cmd = Command::new("tar");
    tar_cmd
        .arg("--sort=name")
        .arg("--owner=0")
        .arg("--group=0")
        .arg("--numeric-owner");
    for ex in excludes {
        tar_cmd.arg("--exclude").arg(ex);
    }
    tar_cmd
        .arg("-cf")
        .arg("-")
        .arg("-C")
        .arg(parent_dir)
        .arg(entry_name)
        .stdout(Stdio::piped());

    let mut tar_child = tar_cmd
        .spawn()
        .with_context(|| format!("failed to spawn `tar` for {remote_name}"))?;
    let mut tar_stdout = tar_child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing tar stdout pipe"))?;

    let mut rclone_cmd = Command::new(rclone_bin);
    rclone_cmd
        .arg("rcat")
        .arg(remote_dst)
        .arg("--drive-chunk-size")
        .arg(drive_chunk_size)
        .arg("--stats")
        .arg("60s")
        .arg("--stats-one-line")
        .arg("--stats-log-level")
        .arg("NOTICE")
        .stdin(Stdio::piped());
    if let Some(bw) = bwlimit {
        rclone_cmd.arg("--bwlimit").arg(bw);
    }

    let mut rclone_child = rclone_cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{rclone_bin} rcat` for {remote_name}"))?;
    let mut rclone_stdin = rclone_child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing rclone stdin pipe"))?;

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut size_bytes = 0u64;
    loop {
        let n = tar_stdout
            .read(&mut buf)
            .with_context(|| format!("failed reading tar stream for {remote_name}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        rclone_stdin
            .write_all(&buf[..n])
            .with_context(|| format!("failed writing rclone rcat stream for {remote_name}"))?;
        size_bytes += n as u64;
    }
    drop(rclone_stdin);

    let tar_status = tar_child.wait()?;
    let rclone_status = rclone_child.wait()?;
    if !tar_status.success() {
        bail!("`tar` failed for {remote_name} (status {tar_status})");
    }
    if !rclone_status.success() {
        bail!("`{rclone_bin} rcat` failed for {remote_name} (status {rclone_status})");
    }

    Ok(ArchiveItemReceipt {
        remote_name: remote_name.to_string(),
        size_bytes,
        sha256: hex::encode(hasher.finalize()),
    })
}
