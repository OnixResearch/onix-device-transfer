// SPDX-License-Identifier: GPL-3.0-or-later
//! Target-neutral deterministic transfer planning, verification, and adapter dispatch.

pub mod grapheneos_adb;
pub mod mobile_nixos;

use crate::bundle::{BundleFileRecord, BundleManifest, FileCategory};
use crate::policy::{CollisionPolicy, TargetKind, TransferPolicy};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub const PLAN_SCHEMA_V1: &str = "onix-transfer-plan-v1";
pub const VERIFY_SCHEMA_V1: &str = "onix-transfer-verify-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetObservations {
    pub schema: String,
    pub target_kind: TargetKind,
    pub machine_name: String,
    pub online: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_or_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_level: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub android_user_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_bytes: Option<u64>,
    #[serde(default)]
    pub installed_packages: BTreeSet<String>,
    /// Existing target files mapped as `target_path -> lowercase hex sha256`.
    #[serde(default)]
    pub existing_sha256: BTreeMap<String, String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub blockers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedActionKind {
    Push,
    SkipIdentical,
    ConflictFail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedFileAction {
    pub category: FileCategory,
    pub bundle_path: String,
    pub target_path: String,
    pub size_bytes: u64,
    pub expected_sha256: String,
    pub expected_blake3: String,
    pub action: PlannedActionKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferPlan {
    pub schema: String,
    pub plan_digest: String,
    pub bundle_digest: String,
    pub target_kind: TargetKind,
    pub machine_name: String,
    pub total_files: usize,
    pub push_count: usize,
    pub skip_identical_count: usize,
    pub conflict_count: usize,
    pub bytes_to_push: u64,
    pub actions: Vec<PlannedFileAction>,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    pub post_apply_steps: Vec<String>,
    pub non_claims: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyMismatch {
    pub bundle_path: String,
    pub target_path: String,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub schema: String,
    pub bundle_digest: String,
    pub target_kind: TargetKind,
    pub machine_name: String,
    pub verified: bool,
    pub total_expected: usize,
    pub matched: usize,
    pub mismatches: Vec<VerifyMismatch>,
}

pub fn load_observations_fixture(path: &Path) -> Result<TargetObservations> {
    let raw = fs::read(path)
        .with_context(|| format!("failed to read target observations {}", path.display()))?;
    serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse target observations JSON {}", path.display()))
}

/// Pure deterministic mapping from a bundle file to its target path for the chosen target adapter.
pub fn resolve_target_path(
    target_kind: TargetKind,
    staging_subdir: &str,
    file: &BundleFileRecord,
) -> String {
    match target_kind {
        TargetKind::GrapheneosAdb => match file.category {
            FileCategory::Media => format!("/sdcard/DCIM/iPhoneTransfer/{}", file.logical_path),
            FileCategory::VoiceMemos => {
                format!("/sdcard/Recordings/iPhoneTransfer/{}", file.logical_path)
            }
            FileCategory::Contacts => {
                format!("/sdcard/Download/{staging_subdir}/contacts/{}", file.logical_path)
            }
            FileCategory::Calendars => {
                format!("/sdcard/Download/{staging_subdir}/calendars/{}", file.logical_path)
            }
            FileCategory::Messages | FileCategory::MessageAttachments => {
                format!("/sdcard/Download/{staging_subdir}/messages/{}", file.logical_path)
            }
            FileCategory::Calls => {
                format!("/sdcard/Download/{staging_subdir}/calls/{}", file.logical_path)
            }
            FileCategory::Apps => {
                format!("/sdcard/Download/{staging_subdir}/apps/{}", file.logical_path)
            }
        },
        TargetKind::MobileNixosSsh | TargetKind::OnixosTarget => match file.category {
            FileCategory::Media => format!("Pictures/iPhoneTransfer/{}", file.logical_path),
            FileCategory::VoiceMemos => format!("Music/VoiceMemos/{}", file.logical_path),
            FileCategory::Contacts => {
                format!(".local/share/{staging_subdir}/contacts/{}", file.logical_path)
            }
            FileCategory::Calendars => {
                format!(".local/share/{staging_subdir}/calendars/{}", file.logical_path)
            }
            FileCategory::Messages | FileCategory::MessageAttachments => {
                format!(".local/share/{staging_subdir}/messages/{}", file.logical_path)
            }
            FileCategory::Calls => {
                format!(".local/share/{staging_subdir}/calls/{}", file.logical_path)
            }
            FileCategory::Apps => {
                format!(".local/share/{staging_subdir}/apps/{}", file.logical_path)
            }
        },
    }
}

fn collision_policy_for(policy: &TransferPolicy, category: FileCategory) -> CollisionPolicy {
    match category {
        FileCategory::Media => policy.categories.media.collision_policy,
        FileCategory::VoiceMemos => policy.categories.voice_memos.collision_policy,
        FileCategory::Contacts => policy.categories.contacts.collision_policy,
        FileCategory::Calendars => policy.categories.calendars.collision_policy,
        FileCategory::Messages | FileCategory::MessageAttachments => {
            policy.categories.messages.collision_policy
        }
        FileCategory::Calls => policy.categories.calls.collision_policy,
        FileCategory::Apps => policy.categories.apps.collision_policy,
    }
}

/// Pure deterministic planner: diff `manifest` against `observations` under `policy`.
pub fn build_transfer_plan(
    manifest: &BundleManifest,
    policy: &TransferPolicy,
    observations: &TargetObservations,
) -> TransferPlan {
    let mut actions = Vec::with_capacity(manifest.files.len());
    let mut push_count = 0usize;
    let mut skip_identical_count = 0usize;
    let mut conflict_count = 0usize;
    let mut bytes_to_push = 0u64;
    let mut blockers = observations.blockers.clone();
    let mut warnings = observations.warnings.clone();

    if !observations.online {
        blockers.push(format!(
            "target `{}` is not online",
            policy.target.machine_name
        ));
    }

    for file in &manifest.files {
        let target_path =
            resolve_target_path(policy.target.kind, &policy.target.staging_subdir, file);
        let col_policy = collision_policy_for(policy, file.category);
        let (action, reason) = match observations.existing_sha256.get(&target_path) {
            Some(existing) if existing.eq_ignore_ascii_case(&file.sha256) => {
                skip_identical_count += 1;
                (
                    PlannedActionKind::SkipIdentical,
                    Some("target hash matches bundle sha256".to_string()),
                )
            }
            Some(existing) => match col_policy {
                CollisionPolicy::Fail => {
                    conflict_count += 1;
                    blockers.push(format!(
                        "collision on {target_path} (policy=fail): target sha256={existing}, bundle sha256={}",
                        file.sha256
                    ));
                    (
                        PlannedActionKind::ConflictFail,
                        Some(format!("target file differs (existing sha256 {existing})")),
                    )
                }
                CollisionPolicy::SkipIdentical | CollisionPolicy::UpsertByUid => {
                    push_count += 1;
                    bytes_to_push += file.size_bytes;
                    (
                        PlannedActionKind::Push,
                        Some("target file differs; overwriting deterministically".to_string()),
                    )
                }
            },
            None => {
                push_count += 1;
                bytes_to_push += file.size_bytes;
                (PlannedActionKind::Push, None)
            }
        };

        actions.push(PlannedFileAction {
            category: file.category,
            bundle_path: file.bundle_path.clone(),
            target_path,
            size_bytes: file.size_bytes,
            expected_sha256: file.sha256.clone(),
            expected_blake3: file.blake3.clone(),
            action,
            reason,
        });
    }

    if let Some(free) = observations.free_bytes {
        // Require a 10% safety headroom margin over bytes_to_push.
        let needed = bytes_to_push.saturating_add(bytes_to_push / 10);
        if free < needed {
            blockers.push(format!(
                "insufficient target storage: need {needed} bytes (with 10% headroom), only {free} bytes free"
            ));
        }
    }

    let mut post_apply_steps = Vec::new();
    match policy.target.kind {
        TargetKind::GrapheneosAdb => {
            let stage = format!("/sdcard/Download/{}", policy.target.staging_subdir);
            if manifest.counts.messages > 0 || manifest.counts.call_records > 0 {
                if !observations
                    .installed_packages
                    .contains("com.github.tmo1.sms_ie")
                {
                    warnings.push(
                        "com.github.tmo1.sms_ie (SMS Import/Export) is not installed on target; install via Obtainium/F-Droid to import messages.ndjson and calls.json"
                            .to_string(),
                    );
                }
                post_apply_steps.push(format!(
                    "Open SMS Import/Export (com.github.tmo1.sms_ie), temporarily grant Default SMS App, and import {stage}/messages/messages.ndjson and {stage}/calls/calls.json."
                ));
            }
            if manifest.counts.contacts > 0 {
                post_apply_steps.push(format!(
                    "Import {stage}/contacts/contacts.vcf via GrapheneOS Contacts (or sync deterministically over `adb reverse` + Radicale + DAVx5)."
                ));
            }
            if manifest.counts.calendar_events > 0 {
                post_apply_steps.push(format!(
                    "Import {stage}/calendars/calendars.ics via your calendar app or DAVx5 + Radicale."
                ));
            }
            if manifest.counts.mapped_android_apps > 0 {
                post_apply_steps.push(format!(
                    "Import {stage}/apps/obtainium.json into Obtainium (or paste apps/android-apps-snippet.ncl into OnixOS modules/android-apps.ncl)."
                ));
            }
        }
        TargetKind::MobileNixosSsh | TargetKind::OnixosTarget => {
            let stage = format!("~/.local/share/{}", policy.target.staging_subdir);
            if manifest.counts.contacts > 0 || manifest.counts.calendar_events > 0 {
                post_apply_steps.push(format!(
                    "Point vdirsyncer/Evolution/Phosh PIM at {stage}/contacts/contacts.vcf and {stage}/calendars/calendars.ics."
                ));
            }
            if manifest.counts.mapped_nixos_apps > 0 {
                post_apply_steps.push(format!(
                    "Add packages listed in {stage}/apps/nixos-packages.json to your OnixOS / Mobile NixOS configuration."
                ));
            }
        }
    }

    blockers.sort();
    blockers.dedup();
    warnings.sort();
    warnings.dedup();

    let plan_digest = compute_plan_digest(
        &manifest.bundle_digest,
        policy.target.kind,
        &policy.target.machine_name,
        &actions,
    );

    TransferPlan {
        schema: PLAN_SCHEMA_V1.to_string(),
        plan_digest,
        bundle_digest: manifest.bundle_digest.clone(),
        target_kind: policy.target.kind,
        machine_name: policy.target.machine_name.clone(),
        total_files: actions.len(),
        push_count,
        skip_identical_count,
        conflict_count,
        bytes_to_push,
        actions,
        blockers,
        warnings,
        post_apply_steps,
        non_claims: manifest.non_claims.clone(),
    }
}

fn compute_plan_digest(
    bundle_digest: &str,
    target_kind: TargetKind,
    machine_name: &str,
    actions: &[PlannedFileAction],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"onix/device-transfer/plan/v1\0");
    hasher.update(bundle_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(format!("{target_kind:?}").as_bytes());
    hasher.update(b"\0");
    hasher.update(machine_name.as_bytes());
    hasher.update(b"\0");
    for a in actions {
        hasher.update(a.bundle_path.as_bytes());
        hasher.update(b"->");
        hasher.update(a.target_path.as_bytes());
        hasher.update(b":");
        hasher.update(a.expected_sha256.as_bytes());
        hasher.update(b":");
        hasher.update(format!("{:?}", a.action).as_bytes());
        hasher.update(b"\0");
    }
    format!("onix-plan-blake3:{}", hasher.finalize().to_hex())
}

/// Pure verifier: check every manifest entry against observed target SHA-256 digests.
pub fn verify_against_observations(
    manifest: &BundleManifest,
    policy: &TransferPolicy,
    observations: &TargetObservations,
) -> VerifyReport {
    let mut matched = 0usize;
    let mut mismatches = Vec::new();

    for file in &manifest.files {
        let target_path =
            resolve_target_path(policy.target.kind, &policy.target.staging_subdir, file);
        match observations.existing_sha256.get(&target_path) {
            Some(actual) if actual.eq_ignore_ascii_case(&file.sha256) => {
                matched += 1;
            }
            Some(actual) => {
                mismatches.push(VerifyMismatch {
                    bundle_path: file.bundle_path.clone(),
                    target_path,
                    expected_sha256: file.sha256.clone(),
                    actual_sha256: Some(actual.clone()),
                    reason: "sha256 digest mismatch".to_string(),
                });
            }
            None => {
                mismatches.push(VerifyMismatch {
                    bundle_path: file.bundle_path.clone(),
                    target_path,
                    expected_sha256: file.sha256.clone(),
                    actual_sha256: None,
                    reason: "file missing on target".to_string(),
                });
            }
        }
    }

    VerifyReport {
        schema: VERIFY_SCHEMA_V1.to_string(),
        bundle_digest: manifest.bundle_digest.clone(),
        target_kind: policy.target.kind,
        machine_name: policy.target.machine_name.clone(),
        verified: mismatches.is_empty(),
        total_expected: manifest.files.len(),
        matched,
        mismatches,
    }
}

/// Ensure a target path has no shell metacharacters before passing to remote shells.
pub fn validate_safe_remote_path(path: &str) -> Result<()> {
    if path.is_empty() || path.contains('\0') || path.contains('\n') || path.contains('\r') {
        bail!("unsafe control character in remote path");
    }
    if path.contains("..") {
        bail!("forbidden parent traversal in remote path: {path}");
    }
    Ok(())
}

pub fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
