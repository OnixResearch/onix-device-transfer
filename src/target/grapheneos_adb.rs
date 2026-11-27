// SPDX-License-Identifier: GPL-3.0-or-later
//! GrapheneOS / Android ADB target adapter.
//!
//! Uses `adb` (matching OnixOS's `cli/src/cmd/android.rs` pattern) with explicit
//! `--user <id>` profile scoping, on-device `sha256sum` verification, and
//! deterministic MediaStore volume scanning.

use crate::bundle::{BundleManifest, FileCategory};
use crate::policy::{TargetKind, TransferPolicy};
use crate::target::{
    PlannedActionKind, TargetObservations, TransferPlan, VerifyReport, shell_single_quote,
    validate_safe_remote_path, verify_against_observations,
};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

fn adb_cmd(serial: Option<&str>) -> Command {
    let mut cmd = Command::new("adb");
    if let Some(s) = serial {
        cmd.arg("-s").arg(s);
    }
    cmd
}

/// Read-only live probe of an attached GrapheneOS / Android Pixel over ADB.
pub fn observe_grapheneos_adb(
    machine_name: &str,
    serial: Option<&str>,
    android_user_id: u32,
    staging_subdir: &str,
) -> TargetObservations {
    let mut warnings = Vec::new();
    let mut blockers = Vec::new();

    let devices_out = match Command::new("adb").arg("devices").output() {
        Ok(o) => o,
        Err(err) => {
            blockers.push(format!("`adb` binary unavailable: {err}"));
            return empty_offline_obs(machine_name, serial, android_user_id, warnings, blockers);
        }
    };

    if !devices_out.status.success() {
        blockers.push(format!(
            "`adb devices` failed: {}",
            String::from_utf8_lossy(&devices_out.stderr).trim()
        ));
        return empty_offline_obs(machine_name, serial, android_user_id, warnings, blockers);
    }

    let stdout = String::from_utf8_lossy(&devices_out.stdout);
    let online_serials: Vec<String> = stdout
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let s = parts.next()?;
            let state = parts.next()?;
            (state == "device").then(|| s.to_string())
        })
        .collect();

    let resolved_serial = match serial {
        Some(pinned) => {
            if online_serials.iter().any(|s| s == pinned) {
                Some(pinned.to_string())
            } else {
                blockers.push(format!("pinned adb serial `{pinned}` is not online"));
                None
            }
        }
        None => match online_serials.len() {
            0 => {
                blockers.push(
                    "no Android/GrapheneOS device attached over ADB (enable USB debugging & authorize host)"
                        .to_string(),
                );
                None
            }
            1 => Some(online_serials[0].clone()),
            n => {
                blockers.push(format!(
                    "multiple ADB devices attached ({n}); pass --serial to select deterministically"
                ));
                None
            }
        },
    };

    let Some(active_serial) = resolved_serial else {
        return empty_offline_obs(machine_name, serial, android_user_id, warnings, blockers);
    };

    let model = adb_shell_trim(Some(&active_serial), "getprop ro.product.model").ok();
    let os_fingerprint = adb_shell_trim(Some(&active_serial), "getprop ro.build.fingerprint").ok();
    let api_level = adb_shell_trim(Some(&active_serial), "getprop ro.build.version.sdk")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());

    if let Some(fp) = &os_fingerprint {
        if !fp.to_ascii_lowercase().contains("graphene") {
            warnings.push(format!(
                "device fingerprint does not mention GrapheneOS (`{fp}`); continuing with generic ADB adapter"
            ));
        }
    }

    let free_bytes = probe_sdcard_free_bytes(&active_serial).ok();
    let installed_packages = probe_installed_packages(&active_serial, android_user_id)
        .unwrap_or_else(|e| {
            warnings.push(format!("failed to list installed packages: {e}"));
            BTreeSet::new()
        });

    let managed_roots = [
        "/sdcard/DCIM/iPhoneTransfer".to_string(),
        "/sdcard/Recordings/iPhoneTransfer".to_string(),
        format!("/sdcard/Download/{staging_subdir}"),
    ];
    let existing_sha256 = probe_remote_sha256(&active_serial, &managed_roots).unwrap_or_else(|e| {
        warnings.push(format!("failed to hash existing target files: {e}"));
        BTreeMap::new()
    });

    TargetObservations {
        schema: "onix-transfer-target-observations-v1".to_string(),
        target_kind: TargetKind::GrapheneosAdb,
        machine_name: machine_name.to_string(),
        online: true,
        serial_or_host: Some(active_serial),
        model,
        os_fingerprint,
        api_level,
        android_user_id: Some(android_user_id),
        free_bytes,
        installed_packages,
        existing_sha256,
        warnings,
        blockers,
    }
}

fn empty_offline_obs(
    machine_name: &str,
    serial: Option<&str>,
    android_user_id: u32,
    warnings: Vec<String>,
    blockers: Vec<String>,
) -> TargetObservations {
    TargetObservations {
        schema: "onix-transfer-target-observations-v1".to_string(),
        target_kind: TargetKind::GrapheneosAdb,
        machine_name: machine_name.to_string(),
        online: false,
        serial_or_host: serial.map(|s| s.to_string()),
        model: None,
        os_fingerprint: None,
        api_level: None,
        android_user_id: Some(android_user_id),
        free_bytes: None,
        installed_packages: BTreeSet::new(),
        existing_sha256: BTreeMap::new(),
        warnings,
        blockers,
    }
}

fn adb_shell_trim(serial: Option<&str>, script: &str) -> Result<String> {
    let out = adb_cmd(serial)
        .arg("shell")
        .arg(script)
        .output()
        .with_context(|| format!("failed to invoke `adb shell {script}`"))?;
    if !out.status.success() {
        bail!(
            "`adb shell` exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn probe_sdcard_free_bytes(serial: &str) -> Result<u64> {
    let out = adb_shell_trim(Some(serial), "df -k /sdcard")?;
    for line in out.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Filesystem 1K-blocks Used Available Use% Mounted
        if cols.len() >= 4 {
            if let Ok(avail_kb) = cols[3].parse::<u64>() {
                return Ok(avail_kb * 1024);
            }
        }
    }
    bail!("could not parse `df -k /sdcard` output: {out}")
}

fn probe_installed_packages(serial: &str, user_id: u32) -> Result<BTreeSet<String>> {
    let out = adb_shell_trim(Some(serial), &format!("pm list packages --user {user_id}"))?;
    let mut pkgs = BTreeSet::new();
    for line in out.lines() {
        if let Some(pkg) = line.trim().strip_prefix("package:") {
            pkgs.insert(pkg.to_string());
        }
    }
    Ok(pkgs)
}

fn probe_remote_sha256(serial: &str, roots: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for root in roots {
        validate_safe_remote_path(root)?;
        let q = shell_single_quote(root);
        let script = format!(
            "if [ -d {q} ]; then find {q} -type f -exec sha256sum {{}} +; fi"
        );
        let out = adb_shell_trim(Some(serial), &script)?;
        for line in out.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            // toybox sha256sum outputs: `<64-hex>  <path>`
            if let Some((hash, rest)) = trimmed.split_once(char::is_whitespace) {
                let path = rest.trim_start();
                if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) && !path.is_empty()
                {
                    map.insert(path.to_string(), hash.to_ascii_lowercase());
                }
            }
        }
    }
    Ok(map)
}

#[derive(Debug, Clone)]
pub struct ApplySummary {
    pub pushed: usize,
    pub skipped_identical: usize,
    pub verify_report: VerifyReport,
}

/// Idempotently apply a `TransferPlan` to a GrapheneOS Pixel over ADB, trigger MediaStore scan,
/// and verify every file's on-device SHA-256 against the bundle manifest.
pub fn apply_grapheneos_adb(
    bundle_dir: &Path,
    manifest: &BundleManifest,
    policy: &TransferPolicy,
    plan: &TransferPlan,
    serial: Option<&str>,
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
    let mut touched_media = false;
    let mut created_dirs: BTreeSet<String> = BTreeSet::new();

    for action in &plan.actions {
        match action.action {
            PlannedActionKind::SkipIdentical => {
                skipped_identical += 1;
            }
            PlannedActionKind::ConflictFail => {
                bail!("unresolved conflict for {}", action.target_path);
            }
            PlannedActionKind::Push => {
                validate_safe_remote_path(&action.target_path)?;
                let src_path = bundle_dir.join(&action.bundle_path);
                if !dry_run {
                    if let Some(parent) = Path::new(&action.target_path).parent() {
                        let parent_str = parent.to_string_lossy().to_string();
                        if created_dirs.insert(parent_str.clone()) {
                            let q = shell_single_quote(&parent_str);
                            adb_shell_trim(serial, &format!("mkdir -p {q}"))?;
                        }
                    }
                    let status = adb_cmd(serial)
                        .arg("push")
                        .arg(&src_path)
                        .arg(&action.target_path)
                        .status()
                        .with_context(|| {
                            format!(
                                "failed to invoke `adb push {} {}`",
                                src_path.display(),
                                action.target_path
                            )
                        })?;
                    if !status.success() {
                        bail!(
                            "`adb push` failed for {} -> {} (status {status})",
                            src_path.display(),
                            action.target_path
                        );
                    }
                }
                if matches!(
                    action.category,
                    FileCategory::Media | FileCategory::VoiceMemos
                ) {
                    touched_media = true;
                }
                pushed += 1;
            }
        }
    }

    if !dry_run && touched_media {
        // Trigger Android MediaStore indexing deterministically.
        let _ = adb_shell_trim(
            serial,
            "content call --uri content://media --method scan_volume --arg external_primary",
        );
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
        let post_obs = observe_grapheneos_adb(
            &policy.target.machine_name,
            serial,
            policy.target.android_user_id,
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
