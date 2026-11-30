// SPDX-License-Identifier: GPL-3.0-or-later
//! On-device Android / GrapheneOS import launcher over ADB.
//!
//! Resolves MediaStore `content://media/external/file/<id>` URIs for staged
//! `.vcf` / `.ics` files and launches native Android `VIEW` intents (avoiding
//! `FileUriExposedException` on Android 7+), or launches `sms-ie` / Obtainium.

use crate::policy::{TargetKind, load_policy};
use anyhow::{Context, Result, bail};
use clap::{Args as ClapArgs, ValueEnum};
use serde::Serialize;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportKind {
    Contacts,
    Calendars,
    Messages,
    Obtainium,
}

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Which staged data class to launch import for on the GrapheneOS device
    #[arg(long, value_enum, default_value_t = ImportKind::Contacts)]
    pub kind: ImportKind,

    /// Transfer policy file (.ncl or .json)
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Optional ADB serial override
    #[arg(long, short = 's')]
    pub serial: Option<String>,

    /// Android / GrapheneOS user profile ID override (default from policy, 0 = Owner)
    #[arg(long)]
    pub user: Option<u32>,

    /// Print the ADB intent commands without executing them on the device
    #[arg(long)]
    pub dry_run: bool,

    /// Emit machine-readable JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
pub struct ImportAssistReport {
    pub schema: String,
    pub kind: ImportKind,
    pub user_id: u32,
    pub target_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_uri: Option<String>,
    pub launched: bool,
    pub dry_run: bool,
    pub note: String,
}

fn adb_cmd(serial: Option<&str>) -> Command {
    let mut cmd = Command::new("adb");
    if let Some(s) = serial {
        cmd.arg("-s").arg(s);
    }
    cmd
}

fn adb_shell(serial: Option<&str>, script: &str) -> Result<String> {
    let out = adb_cmd(serial)
        .arg("shell")
        .arg(script)
        .output()
        .with_context(|| format!("failed to run `adb shell {script}`"))?;
    if !out.status.success() {
        bail!(
            "`adb shell` failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Query MediaStore for the numeric `_id` of a staged file path under `/sdcard/...` or `/storage/emulated/<u/...>`.
pub fn resolve_mediastore_content_uri(
    serial: Option<&str>,
    staging_subdir: &str,
    rel_suffix: &str,
) -> Result<Option<String>> {
    let pattern = format!("%/{staging_subdir}/{rel_suffix}");
    let query = format!(
        "content query --uri content://media/external/file --projection _id:_data --where \"_data LIKE '{pattern}'\""
    );
    let out = adb_shell(serial, &query)?;
    Ok(parse_mediastore_id(&out).map(|id| format!("content://media/external/file/{id}")))
}

/// Pure parser for Android `content query` rows like `Row: 0 _id=1823, _data=...`.
pub fn parse_mediastore_id(stdout: &str) -> Option<u64> {
    for line in stdout.lines() {
        if let Some(idx) = line.find("_id=") {
            let rest = &line[idx + 4..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(id) = digits.parse::<u64>() {
                return Some(id);
            }
        }
    }
    None
}

pub fn trigger_import(
    serial: Option<&str>,
    user_id: u32,
    staging_subdir: &str,
    kind: ImportKind,
    dry_run: bool,
) -> Result<ImportAssistReport> {
    match kind {
        ImportKind::Contacts | ImportKind::Calendars => {
            let (rel_suffix, mime, label) = match kind {
                ImportKind::Contacts => ("contacts/contacts.vcf", "text/x-vcard", "Contacts (.vcf)"),
                ImportKind::Calendars => ("calendars/calendars.ics", "text/calendar", "Calendars (.ics)"),
                _ => unreachable!(),
            };
            let target_path = format!("/sdcard/Download/{staging_subdir}/{rel_suffix}");

            if dry_run {
                return Ok(ImportAssistReport {
                    schema: "onix-transfer-import-assist-v1".to_string(),
                    kind,
                    user_id,
                    target_path,
                    content_uri: None,
                    launched: false,
                    dry_run: true,
                    note: format!("Dry-run: would resolve MediaStore URI for {label} and launch android.intent.action.VIEW"),
                });
            }

            let mut uri = resolve_mediastore_content_uri(serial, staging_subdir, rel_suffix)?;
            if uri.is_none() {
                // Trigger a volume scan once and retry MediaStore lookup.
                let _ = adb_shell(
                    serial,
                    "content call --uri content://media --method scan_volume --arg external_primary",
                );
                uri = resolve_mediastore_content_uri(serial, staging_subdir, rel_suffix)?;
            }

            let Some(content_uri) = uri else {
                bail!(
                    "could not find `{target_path}` in Android MediaStore; ensure `onix-transfer apply` has pushed the file"
                );
            };

            let start_cmd = format!(
                "am start --user {user_id} -a android.intent.action.VIEW -d '{content_uri}' -t '{mime}' --grant-read-uri-permission"
            );
            let out = adb_shell(serial, &start_cmd)?;
            Ok(ImportAssistReport {
                schema: "onix-transfer-import-assist-v1".to_string(),
                kind,
                user_id,
                target_path,
                content_uri: Some(content_uri),
                launched: true,
                dry_run: false,
                note: format!(
                    "Launched {label} import prompt on device (confirm on screen). adb output: {}",
                    out.lines().next().unwrap_or("ok")
                ),
            })
        }
        ImportKind::Messages => {
            let target_path = format!("/sdcard/Download/{staging_subdir}/messages/messages-sms-ie-v2.zip");
            if dry_run {
                return Ok(ImportAssistReport {
                    schema: "onix-transfer-import-assist-v1".to_string(),
                    kind,
                    user_id,
                    target_path,
                    content_uri: None,
                    launched: false,
                    dry_run: true,
                    note: "Dry-run: would launch com.github.tmo1.sms_ie on device".to_string(),
                });
            }
            let pkgs = adb_shell(serial, &format!("pm list packages --user {user_id}"))?;
            if !pkgs.lines().any(|l| l.trim() == "package:com.github.tmo1.sms_ie") {
                return Ok(ImportAssistReport {
                    schema: "onix-transfer-import-assist-v1".to_string(),
                    kind,
                    user_id,
                    target_path,
                    content_uri: None,
                    launched: false,
                    dry_run: false,
                    note: "com.github.tmo1.sms_ie is not installed yet; install from https://github.com/tmo1/sms-ie (or Obtainium) then re-run `onix-transfer import-assist --kind messages`.".to_string(),
                });
            }
            let _ = adb_shell(
                serial,
                &format!("monkey --user {user_id} -p com.github.tmo1.sms_ie -c android.intent.category.LAUNCHER 1"),
            )?;
            Ok(ImportAssistReport {
                schema: "onix-transfer-import-assist-v1".to_string(),
                kind,
                user_id,
                target_path: target_path.clone(),
                content_uri: None,
                launched: true,
                dry_run: false,
                note: format!("Launched SMS Import / Export on device; select Import Messages -> {target_path} and Import Call Log -> calls/calls.json."),
            })
        }
        ImportKind::Obtainium => {
            let target_path = format!("/sdcard/Download/{staging_subdir}/apps/obtainium.json");
            if dry_run {
                return Ok(ImportAssistReport {
                    schema: "onix-transfer-import-assist-v1".to_string(),
                    kind,
                    user_id,
                    target_path,
                    content_uri: None,
                    launched: false,
                    dry_run: true,
                    note: "Dry-run: would launch Obtainium / ObtainX on device".to_string(),
                });
            }
            let pkgs = adb_shell(serial, &format!("pm list packages --user {user_id}"))?;
            let found = ["dev.imranr.obtainium", "dev.imranr.obtainium.fdroid", "dev.bikram.obtainx"]
                .into_iter()
                .find(|p| pkgs.lines().any(|l| l.trim() == format!("package:{p}")));
            let Some(pkg) = found else {
                return Ok(ImportAssistReport {
                    schema: "onix-transfer-import-assist-v1".to_string(),
                    kind,
                    user_id,
                    target_path,
                    content_uri: None,
                    launched: false,
                    dry_run: false,
                    note: "Obtainium is not installed; install Obtainium or import apps/android-apps-snippet.ncl into OnixOS.".to_string(),
                });
            };
            let _ = adb_shell(
                serial,
                &format!("monkey --user {user_id} -p {pkg} -c android.intent.category.LAUNCHER 1"),
            )?;
            Ok(ImportAssistReport {
                schema: "onix-transfer-import-assist-v1".to_string(),
                kind,
                user_id,
                target_path: target_path.clone(),
                content_uri: None,
                launched: true,
                dry_run: false,
                note: format!("Launched `{pkg}` on device; use Import/Export -> Import -> {target_path}."),
            })
        }
    }
}

pub fn run(args: Args) -> Result<()> {
    let mut policy = load_policy(args.policy.as_deref())?;
    if let Some(s) = args.serial {
        policy.target.adb_serial = Some(s);
    }
    if let Some(u) = args.user {
        policy.target.android_user_id = u;
    }
    if policy.target.kind != TargetKind::GrapheneosAdb {
        bail!("`import-assist` is only supported for grapheneos_adb targets");
    }

    let report = trigger_import(
        policy.target.adb_serial.as_deref(),
        policy.target.android_user_id,
        &policy.target.staging_subdir,
        args.kind,
        args.dry_run,
    )?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Import assist ({:?}): {}", report.kind, report.note);
        if let Some(uri) = &report.content_uri {
            println!("  MediaStore URI: {uri}");
        }
    }
    Ok(())
}
