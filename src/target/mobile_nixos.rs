// SPDX-License-Identifier: GPL-3.0-or-later
//! Future Mobile NixOS / OnixOS (`mobile_fastboot`) SSH target adapter.
//!
//! Materializes the exact same `onix-transfer-bundle-v1` onto a Linux phone
//! under XDG / preservation paths using SSH + SCP + remote `sha256sum` verification.

use crate::bundle::BundleManifest;
use crate::policy::{TargetKind, TransferPolicy};
use crate::target::grapheneos_adb::ApplySummary;
use crate::target::{
    PlannedActionKind, TargetObservations, TransferPlan, VerifyReport, shell_single_quote,
    validate_safe_remote_path, verify_against_observations,
};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

pub fn observe_mobile_nixos_ssh(
    machine_name: &str,
    target_kind: TargetKind,
    ssh_host: Option<&str>,
    staging_subdir: &str,
) -> TargetObservations {
    let mut warnings = Vec::new();
    let mut blockers = Vec::new();

    let Some(host) = ssh_host.filter(|s| !s.trim().is_empty()) else {
        blockers.push("target.ssh_host is required for mobile_nixos_ssh / onixos_target".to_string());
        return TargetObservations {
            schema: "onix-transfer-target-observations-v1".to_string(),
            target_kind,
            machine_name: machine_name.to_string(),
            online: false,
            serial_or_host: None,
            model: None,
            os_fingerprint: None,
            api_level: None,
            android_user_id: None,
            free_bytes: None,
            installed_packages: BTreeSet::new(),
            existing_sha256: BTreeMap::new(),
            warnings,
            blockers,
        };
    };

    let probe = Command::new("ssh")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg(host)
        .arg("uname -srm; df -k \"$HOME\" | tail -n 1")
        .output();

    let Ok(out) = probe else {
        blockers.push("`ssh` binary unavailable".to_string());
        return offline_ssh(machine_name, target_kind, host, warnings, blockers);
    };
    if !out.status.success() {
        blockers.push(format!(
            "SSH preflight failed for `{host}`: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
        return offline_ssh(machine_name, target_kind, host, warnings, blockers);
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut lines = stdout.lines();
    let os_fingerprint = lines.next().map(|s| s.trim().to_string());
    let free_bytes = lines.next().and_then(|df_line| {
        let cols: Vec<&str> = df_line.split_whitespace().collect();
        cols.get(3)?.parse::<u64>().ok().map(|kb| kb * 1024)
    });

    let roots = [
        "Pictures/iPhoneTransfer".to_string(),
        "Music/VoiceMemos".to_string(),
        format!(".local/share/{staging_subdir}"),
    ];
    let existing_sha256 = probe_ssh_sha256(host, &roots).unwrap_or_else(|e| {
        warnings.push(format!("failed to hash existing files over SSH: {e}"));
        BTreeMap::new()
    });

    TargetObservations {
        schema: "onix-transfer-target-observations-v1".to_string(),
        target_kind,
        machine_name: machine_name.to_string(),
        online: true,
        serial_or_host: Some(host.to_string()),
        model: None,
        os_fingerprint,
        api_level: None,
        android_user_id: None,
        free_bytes,
        installed_packages: BTreeSet::new(),
        existing_sha256,
        warnings,
        blockers,
    }
}

fn offline_ssh(
    machine_name: &str,
    target_kind: TargetKind,
    host: &str,
    warnings: Vec<String>,
    blockers: Vec<String>,
) -> TargetObservations {
    TargetObservations {
        schema: "onix-transfer-target-observations-v1".to_string(),
        target_kind,
        machine_name: machine_name.to_string(),
        online: false,
        serial_or_host: Some(host.to_string()),
        model: None,
        os_fingerprint: None,
        api_level: None,
        android_user_id: None,
        free_bytes: None,
        installed_packages: BTreeSet::new(),
        existing_sha256: BTreeMap::new(),
        warnings,
        blockers,
    }
}

fn probe_ssh_sha256(host: &str, roots: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for root in roots {
        validate_safe_remote_path(root)?;
        let q = shell_single_quote(root);
        let script = format!("cd \"$HOME\" && if [ -d {q} ]; then find {q} -type f -exec sha256sum {{}} +; fi");
        let out = Command::new("ssh")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg(host)
            .arg(&script)
            .output()
            .with_context(|| format!("failed to run remote sha256sum on {host}"))?;
        if !out.status.success() {
            continue;
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some((hash, rest)) = line.trim().split_once(char::is_whitespace) {
                let path = rest.trim_start().trim_start_matches("./");
                if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) && !path.is_empty()
                {
                    map.insert(path.to_string(), hash.to_ascii_lowercase());
                }
            }
        }
    }
    Ok(map)
}

pub fn apply_mobile_nixos_ssh(
    bundle_dir: &Path,
    manifest: &BundleManifest,
    policy: &TransferPolicy,
    plan: &TransferPlan,
    ssh_host: &str,
    dry_run: bool,
) -> Result<ApplySummary> {
    if !plan.blockers.is_empty() {
        bail!(
            "refusing to apply blocked plan:\n  - {}",
            plan.blockers.join("\n  - ")
        );
    }

    let mut pushed = 0usize;
    let mut skipped_identical = 0usize;
    let mut created_dirs: BTreeSet<String> = BTreeSet::new();

    for action in &plan.actions {
        match action.action {
            PlannedActionKind::SkipIdentical => skipped_identical += 1,
            PlannedActionKind::ConflictFail => {
                bail!("unresolved conflict for {}", action.target_path);
            }
            PlannedActionKind::Push => {
                validate_safe_remote_path(&action.target_path)?;
                let src_path = bundle_dir.join(&action.bundle_path);
                if !dry_run {
                    if let Some(parent) = Path::new(&action.target_path).parent() {
                        let parent_str = parent.to_string_lossy().to_string();
                        if !parent_str.is_empty() && created_dirs.insert(parent_str.clone()) {
                            let q = shell_single_quote(&parent_str);
                            let status = Command::new("ssh")
                                .arg("-o")
                                .arg("BatchMode=yes")
                                .arg(ssh_host)
                                .arg(format!("cd \"$HOME\" && mkdir -p {q}"))
                                .status()?;
                            if !status.success() {
                                bail!("remote mkdir -p failed for {parent_str}");
                            }
                        }
                    }
                    let remote_dest = format!("{ssh_host}:{}", action.target_path);
                    let status = Command::new("scp")
                        .arg("-p")
                        .arg(&src_path)
                        .arg(&remote_dest)
                        .status()
                        .with_context(|| {
                            format!("failed to invoke scp {} -> {remote_dest}", src_path.display())
                        })?;
                    if !status.success() {
                        bail!("`scp` failed for {} -> {remote_dest}", src_path.display());
                    }
                }
                pushed += 1;
            }
        }
    }

    let verify_report = if dry_run {
        VerifyReport {
            schema: crate::target::VERIFY_SCHEMA_V1.to_string(),
            bundle_digest: manifest.bundle_digest.clone(),
            target_kind: policy.target.kind,
            machine_name: policy.target.machine_name.clone(),
            verified: true,
            total_expected: manifest.files.len(),
            matched: manifest.files.len(),
            mismatches: Vec::new(),
        }
    } else {
        let post_obs = observe_mobile_nixos_ssh(
            &policy.target.machine_name,
            policy.target.kind,
            Some(ssh_host),
            &policy.target.staging_subdir,
        );
        verify_against_observations(manifest, policy, &post_obs)
    };

    Ok(ApplySummary {
        pushed,
        skipped_identical,
        verify_report,
    })
}
