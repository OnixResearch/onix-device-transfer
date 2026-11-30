// SPDX-License-Identifier: GPL-3.0-or-later
use crate::bundle::{FileCategory, load_and_verify_bundle, load_bundle_manifest_fast};
use crate::policy::{TargetKind, load_policy};
use crate::target::{
    grapheneos_adb, load_observations_fixture, mobile_nixos, verify_against_observations,
};
use anyhow::{Result, bail};
use clap::Args as ClapArgs;
use std::path::PathBuf;

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Path to an existing `onix-transfer-bundle-v1` directory
    #[arg(long)]
    pub bundle: PathBuf,

    /// Transfer policy file (.ncl or .json)
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Optional ADB serial override
    #[arg(long, short = 's')]
    pub serial: Option<String>,

    /// Optional SSH host override
    #[arg(long)]
    pub ssh_host: Option<String>,

    /// Read target observations from a fixture JSON file instead of contacting ADB/SSH
    #[arg(long)]
    pub observations: Option<PathBuf>,

    /// Validate manifest digest and file sizes without re-hashing every local bundle file
    #[arg(long)]
    pub skip_bundle_rehash: bool,

    /// Exclude standalone `messages/attachments/*` sidecar files
    #[arg(long)]
    pub skip_message_attachments: bool,

    /// Emit machine-readable JSON verification report
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: Args) -> Result<()> {
    let mut policy = load_policy(args.policy.as_deref())?;
    if let Some(s) = args.serial {
        policy.target.adb_serial = Some(s);
    }
    if let Some(h) = args.ssh_host {
        policy.target.ssh_host = Some(h);
    }

    let mut manifest = if args.skip_bundle_rehash {
        load_bundle_manifest_fast(&args.bundle)?
    } else {
        load_and_verify_bundle(&args.bundle)?
    };
    if args.skip_message_attachments {
        manifest
            .files
            .retain(|f| f.category != FileCategory::MessageAttachments);
    }
    let observations = if let Some(obs_path) = args.observations {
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

    if !observations.online {
        bail!(
            "target `{}` is offline: {}",
            policy.target.machine_name,
            observations.blockers.join("; ")
        );
    }

    let report = verify_against_observations(&manifest, &policy, &observations);
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Verification: {} ({}/{} matched)",
            if report.verified { "PASS" } else { "FAIL" },
            report.matched,
            report.total_expected
        );
        for m in &report.mismatches {
            println!("  [MISMATCH] {} ({}): {}", m.target_path, m.bundle_path, m.reason);
        }
    }

    if !report.verified {
        bail!(
            "verification failed: {} file(s) missing or mismatched",
            report.mismatches.len()
        );
    }
    Ok(())
}
