// SPDX-License-Identifier: GPL-3.0-or-later
use crate::bundle::{FileCategory, load_and_verify_bundle, load_bundle_manifest_fast};
use crate::ledger::{OperationLedgerWriter, TransferOperationResult, default_operation_root};
use crate::policy::{TargetKind, load_policy};
use crate::target::{
    build_transfer_plan, grapheneos_adb, load_observations_fixture, mobile_nixos,
};
use anyhow::{Result, bail};
use clap::Args as ClapArgs;
use std::collections::BTreeMap;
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

    /// Optional fixture observations (only valid with --dry-run or mock adb)
    #[arg(long)]
    pub observations: Option<PathBuf>,

    /// Durable operation ledger root directory
    #[arg(long)]
    pub operation_root: Option<PathBuf>,

    /// Validate manifest digest and file sizes without re-hashing every bundle file before push
    #[arg(long)]
    pub skip_bundle_rehash: bool,

    /// Exclude standalone `messages/attachments/*` sidecar files
    #[arg(long)]
    pub skip_message_attachments: bool,

    /// On GrapheneOS targets, launch the native Contacts .vcf import prompt on-device after verification passes
    #[arg(long)]
    pub trigger_import: bool,

    /// Compute plan and simulate apply without mutating the target or writing ledger records
    #[arg(long)]
    pub dry_run: bool,

    /// Emit machine-readable JSON result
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
    let observations = if let Some(obs_path) = &args.observations {
        load_observations_fixture(obs_path)?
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
    if !plan.blockers.is_empty() {
        bail!(
            "transfer plan is blocked:\n  - {}",
            plan.blockers.join("\n  - ")
        );
    }

    // Dry-run does not create operation ledger records (matches OnixOS operation-ledger contract).
    let mut ledger = if args.dry_run {
        None
    } else {
        let root = args.operation_root.unwrap_or_else(default_operation_root);
        let mut norm_args = BTreeMap::new();
        norm_args.insert("plan_digest".to_string(), plan.plan_digest.clone());
        norm_args.insert(
            "android_user_id".to_string(),
            policy.target.android_user_id.to_string(),
        );
        let mut writer = OperationLedgerWriter::open(
            &root,
            "device-transfer-apply",
            &policy.target.machine_name,
            &format!("{:?}", policy.target.kind),
            Some(&manifest.bundle_digest),
            norm_args,
        )?;
        writer.record_event(
            "planned",
            &format!(
                "push={} skip_identical={} bytes={}",
                plan.push_count, plan.skip_identical_count, plan.bytes_to_push
            ),
        )?;
        Some(writer)
    };

    let summary = match policy.target.kind {
        TargetKind::GrapheneosAdb => {
            let active_serial = observations
                .serial_or_host
                .as_deref()
                .or(policy.target.adb_serial.as_deref());
            grapheneos_adb::apply_grapheneos_adb(
                &args.bundle,
                &manifest,
                &policy,
                &plan,
                active_serial,
                args.dry_run,
            )?
        }
        TargetKind::MobileNixosSsh | TargetKind::OnixosTarget => {
            let host = observations
                .serial_or_host
                .as_deref()
                .or(policy.target.ssh_host.as_deref())
                .ok_or_else(|| anyhow::anyhow!("missing target.ssh_host"))?;
            mobile_nixos::apply_mobile_nixos_ssh(
                &args.bundle,
                &manifest,
                &policy,
                &plan,
                host,
                args.dry_run,
            )?
        }
    };

    let op_id = ledger
        .as_ref()
        .map(|l| l.operation_id().to_string())
        .unwrap_or_else(|| "dry-run".to_string());
    let req_digest = ledger
        .as_ref()
        .map(|l| l.request_digest().to_string())
        .unwrap_or_else(|| "dry-run".to_string());

    let result_record = TransferOperationResult {
        schema: "onix-transfer-operation-result-v1".to_string(),
        operation_id: op_id,
        request_digest: req_digest,
        bundle_digest: manifest.bundle_digest.clone(),
        target_machine: policy.target.machine_name.clone(),
        target_kind: format!("{:?}", policy.target.kind),
        files_pushed: summary.pushed,
        files_skipped_identical: summary.skipped_identical,
        files_verified: summary.verify_report.matched,
        files_mismatched: summary.verify_report.mismatches.len(),
        dry_run: args.dry_run,
        verified: summary.verify_report.verified,
    };

    let ledger_path = if let Some(mut writer) = ledger.take() {
        writer.record_event(
            "verified",
            &format!(
                "pushed={} skipped={} matched={} mismatches={}",
                summary.pushed,
                summary.skipped_identical,
                summary.verify_report.matched,
                summary.verify_report.mismatches.len()
            ),
        )?;
        let outcome = if summary.verify_report.verified {
            "succeeded"
        } else {
            "verification_failed"
        };
        Some(writer.finish_with_result(&result_record, outcome)?)
    } else {
        None
    };

    if args.json {
        let out = serde_json::json!({
            "result": result_record,
            "verify": summary.verify_report,
            "ledger_dir": ledger_path,
            "post_apply_steps": plan.post_apply_steps,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Apply {}: pushed={}, skipped_identical={}, verified={}/{}",
            if args.dry_run { "(DRY RUN)" } else { "complete" },
            summary.pushed,
            summary.skipped_identical,
            summary.verify_report.matched,
            summary.verify_report.total_expected
        );
        if let Some(lp) = ledger_path {
            println!("  Ledger receipt: {}", lp.display());
        }
        if !plan.post_apply_steps.is_empty() {
            println!("  Next on-device steps:");
            for step in &plan.post_apply_steps {
                println!("    - {step}");
            }
        }
    }

    if !summary.verify_report.verified {
        bail!(
            "post-apply verification failed with {} mismatch(es)",
            summary.verify_report.mismatches.len()
        );
    }

    if args.trigger_import && !args.dry_run && policy.target.kind == TargetKind::GrapheneosAdb {
        let active_serial = observations
            .serial_or_host
            .as_deref()
            .or(policy.target.adb_serial.as_deref());
        match crate::cmd::import_assist::trigger_import(
            active_serial,
            policy.target.android_user_id,
            &policy.target.staging_subdir,
            crate::cmd::import_assist::ImportKind::Contacts,
            false,
        ) {
            Ok(rep) => {
                if !args.json {
                    println!("  Import assist: {}", rep.note);
                }
            }
            Err(err) => {
                if !args.json {
                    eprintln!("  [WARN] import-assist skipped: {err}");
                }
            }
        }
    }
    Ok(())
}
