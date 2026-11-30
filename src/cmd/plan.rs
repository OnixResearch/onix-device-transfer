// SPDX-License-Identifier: GPL-3.0-or-later
use crate::bundle::{FileCategory, load_and_verify_bundle, load_bundle_manifest_fast};
use crate::policy::{TargetKind, load_policy};
use crate::target::{
    build_transfer_plan, grapheneos_adb, load_observations_fixture, mobile_nixos,
};
use anyhow::Result;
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

    /// Validate manifest digest and file sizes without re-hashing every bundle file
    #[arg(long)]
    pub skip_bundle_rehash: bool,

    /// Exclude standalone `messages/attachments/*` sidecar files (messages.ndjson still embeds inline <=2MiB attachments)
    #[arg(long)]
    pub skip_message_attachments: bool,

    /// Emit machine-readable JSON plan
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

    let plan = build_transfer_plan(&manifest, &policy, &observations);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&plan)?);
    } else {
        println!("Transfer Plan: {}", plan.plan_digest);
        println!("  Bundle:         {}", plan.bundle_digest);
        println!(
            "  Target:         {} ({:?})",
            plan.machine_name, plan.target_kind
        );
        println!(
            "  Actions:        {} push ({} bytes), {} skip_identical, {} conflicts",
            plan.push_count, plan.bytes_to_push, plan.skip_identical_count, plan.conflict_count
        );
        for b in &plan.blockers {
            println!("  [BLOCKER] {b}");
        }
        for w in &plan.warnings {
            println!("  [WARN] {w}");
        }
        if !plan.post_apply_steps.is_empty() {
            println!("  Post-apply steps:");
            for step in &plan.post_apply_steps {
                println!("    - {step}");
            }
        }
    }

    if !plan.blockers.is_empty() {
        anyhow::bail!("transfer plan has {} blocker(s)", plan.blockers.len());
    }
    Ok(())
}
