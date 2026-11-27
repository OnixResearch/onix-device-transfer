// SPDX-License-Identifier: GPL-3.0-or-later
use crate::policy::load_policy;
use crate::source::ios_backup::extract_ios_backup_to_bundle;
use crate::source::ios_usb::{BackupPullDriver, pull_backup_over_usb};
use anyhow::{Context, Result, bail};
use clap::{Args as ClapArgs, ValueEnum};
use crabapple::Authentication;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum UsbDriverArg {
    Idevice,
    Idevicebackup2,
}

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Destination directory for the canonical `onix-transfer-bundle-v1` output
    #[arg(long, short = 'o')]
    pub out: PathBuf,

    /// Transfer policy file (.ncl or .json)
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Extract from an existing local iOS backup directory instead of pulling live over USB
    #[arg(long)]
    pub backup_dir: Option<PathBuf>,

    /// Staging root for fresh USB backups when `--backup-dir` is omitted
    #[arg(long, default_value = "./staging/ios-backups")]
    pub backup_staging: PathBuf,

    /// USB backup driver when pulling live from an attached iPhone
    #[arg(long, value_enum, default_value_t = UsbDriverArg::Idevice)]
    pub driver: UsbDriverArg,

    /// Optional iOS device UDID override
    #[arg(long)]
    pub udid: Option<String>,

    /// Environment variable name holding the iOS backup decryption password
    #[arg(long)]
    pub password_env: Option<String>,

    /// Path to a local file holding the iOS backup decryption password (trimmed of trailing newline)
    #[arg(long)]
    pub password_file: Option<PathBuf>,

    /// Permit extracting an unencrypted iOS backup even if the policy sets require_encrypted = true
    #[arg(long)]
    pub allow_unencrypted: bool,

    /// Emit machine-readable JSON manifest summary
    #[arg(long)]
    pub json: bool,
}

pub async fn run(args: Args) -> Result<()> {
    let mut policy = load_policy(args.policy.as_deref())?;
    if let Some(u) = args.udid {
        policy.source.udid = Some(u);
    }
    if args.allow_unencrypted {
        policy.source.require_encrypted = false;
    }

    let auth = resolve_authentication(args.password_env.as_deref(), args.password_file.as_deref())?;

    let (backup_dir, driver_label, live_apps) = if let Some(dir) = args.backup_dir {
        (dir, "ios_local_backup", BTreeMap::new())
    } else {
        let driver = match args.driver {
            UsbDriverArg::Idevice => BackupPullDriver::IdeviceRust,
            UsbDriverArg::Idevicebackup2 => BackupPullDriver::LibimobiledeviceCli,
        };
        let label = match driver {
            BackupPullDriver::IdeviceRust => "ios_usb_idevice",
            BackupPullDriver::LibimobiledeviceCli => "ios_usb_idevicebackup2",
        };
        let (dir, apps) =
            pull_backup_over_usb(&args.backup_staging, policy.source.udid.as_deref(), driver)
                .await?;
        (dir, label, apps)
    };

    let manifest = extract_ios_backup_to_bundle(
        &backup_dir,
        &auth,
        &policy,
        driver_label,
        &live_apps,
        &args.out,
    )?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&manifest)?);
    } else {
        println!("Bundle created at {}", args.out.display());
        println!("  Digest:       {}", manifest.bundle_digest);
        println!("  Files:        {}", manifest.files.len());
        println!("  Media:        {}", manifest.counts.media_files);
        println!("  Voice memos:  {}", manifest.counts.voice_memo_files);
        println!("  Contacts:     {}", manifest.counts.contacts);
        println!("  Calendars:    {}", manifest.counts.calendar_events);
        println!(
            "  Messages:     {} ({} attachments)",
            manifest.counts.messages, manifest.counts.message_attachments
        );
        println!("  Calls:        {}", manifest.counts.call_records);
        println!(
            "  Apps:         {} iOS -> {} GrapheneOS Obtainium / {} NixOS ({} unmapped)",
            manifest.counts.ios_apps,
            manifest.counts.mapped_android_apps,
            manifest.counts.mapped_nixos_apps,
            manifest.counts.unmapped_apps
        );
        for w in &manifest.warnings {
            println!("  [WARN] {w}");
        }
    }
    Ok(())
}

fn resolve_authentication(
    password_env: Option<&str>,
    password_file: Option<&std::path::Path>,
) -> Result<Authentication> {
    if password_env.is_some() && password_file.is_some() {
        bail!("pass at most one of --password-env or --password-file");
    }
    if let Some(var_name) = password_env {
        let pw = std::env::var(var_name)
            .with_context(|| format!("password env var `{var_name}` is not set"))?;
        return Ok(Authentication::Password(pw));
    }
    if let Some(path) = password_file {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read password file {}", path.display()))?;
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
        return Ok(Authentication::Password(trimmed));
    }
    Ok(Authentication::None)
}
