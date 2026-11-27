// SPDX-License-Identifier: GPL-3.0-or-later
use crate::policy::{TargetKind, load_policy};
use crate::source::{SourcePreflightReport, ios_usb};
use crate::target::{
    TargetObservations, grapheneos_adb, load_observations_fixture, mobile_nixos,
};
use anyhow::Result;
use clap::Args as ClapArgs;
use serde::Serialize;
use std::path::PathBuf;

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Transfer policy file (.ncl or .json); defaults to GrapheneOS policy when omitted
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Optional local iOS backup directory to check instead of live USB usbmuxd
    #[arg(long)]
    pub backup_dir: Option<PathBuf>,

    /// Optional iOS device UDID override
    #[arg(long)]
    pub udid: Option<String>,

    /// Optional ADB serial override for GrapheneOS target
    #[arg(long, short = 's')]
    pub serial: Option<String>,

    /// Optional SSH host override for Mobile NixOS / OnixOS target
    #[arg(long)]
    pub ssh_host: Option<String>,

    /// Read target observations from a fixture JSON file instead of contacting ADB/SSH
    #[arg(long)]
    pub observations: Option<PathBuf>,

    /// Emit machine-readable JSON report
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct PreflightReport {
    schema: String,
    ready: bool,
    source: SourcePreflightReport,
    target: TargetObservations,
}

pub async fn run(args: Args) -> Result<()> {
    let mut policy = load_policy(args.policy.as_deref())?;
    if let Some(u) = args.udid {
        policy.source.udid = Some(u);
    }
    if let Some(s) = args.serial {
        policy.target.adb_serial = Some(s);
    }
    if let Some(h) = args.ssh_host {
        policy.target.ssh_host = Some(h);
    }

    let source = if let Some(backup_dir) = args.backup_dir {
        let mut blockers = Vec::new();
        let mut warnings = Vec::new();
        if !backup_dir.is_dir() {
            blockers.push(format!(
                "backup directory does not exist: {}",
                backup_dir.display()
            ));
        } else if !backup_dir.join("Manifest.plist").is_file() {
            blockers.push(format!(
                "Manifest.plist not found inside {}",
                backup_dir.display()
            ));
        } else if !backup_dir.join("Manifest.db").is_file() {
            warnings.push(format!(
                "Manifest.db not found inside {}",
                backup_dir.display()
            ));
        }
        SourcePreflightReport {
            driver: "ios_local_backup".to_string(),
            ready: blockers.is_empty(),
            devices: Vec::new(),
            warnings,
            blockers,
        }
    } else {
        ios_usb::preflight_usb(
            policy.source.udid.as_deref(),
            policy.source.require_encrypted,
        )
        .await
    };

    let target = if let Some(obs_path) = args.observations {
        load_observations_fixture(&obs_path)?
    } else {
        match policy.target.kind {
            TargetKind::GrapheneosAdb => grapheneos_adb::observe_grapheneos_adb(
                &policy.target.machine_name,
                policy.target.adb_serial.as_deref(),
                policy.target.android_user_id,
                &policy.target.staging_subdir,
            ),
            TargetKind::MobileNixosSsh | TargetKind::OnixosTarget => {
                mobile_nixos::observe_mobile_nixos_ssh(
                    &policy.target.machine_name,
                    policy.target.kind,
                    policy.target.ssh_host.as_deref(),
                    &policy.target.staging_subdir,
                )
            }
        }
    };

    let ready = source.ready && target.online && target.blockers.is_empty();
    let report = PreflightReport {
        schema: "onix-transfer-preflight-v1".to_string(),
        ready,
        source,
        target,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Preflight status: {}",
            if report.ready { "READY" } else { "BLOCKED" }
        );
        println!(
            "  Source ({}): ready={}, devices={}",
            report.source.driver,
            report.source.ready,
            report.source.devices.len()
        );
        for b in &report.source.blockers {
            println!("    [BLOCKER] {b}");
        }
        for w in &report.source.warnings {
            println!("    [WARN] {w}");
        }
        println!(
            "  Target ({} / {:?}): online={}, free_bytes={:?}",
            report.target.machine_name,
            report.target.target_kind,
            report.target.online,
            report.target.free_bytes
        );
        for b in &report.target.blockers {
            println!("    [BLOCKER] {b}");
        }
        for w in &report.target.warnings {
            println!("    [WARN] {w}");
        }
    }

    if !report.ready {
        anyhow::bail!("preflight found one or more blockers");
    }
    Ok(())
}
