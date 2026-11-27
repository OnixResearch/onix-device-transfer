// SPDX-License-Identifier: GPL-3.0-or-later
//! Declarative transfer policy loading (Nickel or JSON) and curated app mappings.

use crate::bundle::REQUIRED_NON_CLAIMS;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const POLICY_SCHEMA_V1: &str = "onix_device_transfer_policy_v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    #[default]
    IosUsbBackup,
    IosLocalBackup,
    GrapheneosAdbPull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    #[default]
    GrapheneosAdb,
    MobileNixosSsh,
    OnixosTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CategoryMode {
    #[default]
    Lossless,
    Skip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CollisionPolicy {
    #[default]
    SkipIdentical,
    UpsertByUid,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TapbackMode {
    #[default]
    AnnotateText,
    Omit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpec {
    #[serde(default)]
    pub kind: SourceKind,
    #[serde(default = "default_true")]
    pub require_encrypted: bool,
    #[serde(default)]
    pub include_afc_media: bool,
    #[serde(default)]
    pub udid: Option<String>,
}

impl Default for SourceSpec {
    fn default() -> Self {
        Self {
            kind: SourceKind::IosUsbBackup,
            require_encrypted: true,
            include_afc_media: false,
            udid: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSpec {
    #[serde(default)]
    pub kind: TargetKind,
    #[serde(default = "default_machine_name")]
    pub machine_name: String,
    #[serde(default)]
    pub adb_serial: Option<String>,
    #[serde(default)]
    pub android_user_id: u32,
    #[serde(default)]
    pub ssh_host: Option<String>,
    #[serde(default = "default_staging_subdir")]
    pub staging_subdir: String,
}

impl Default for TargetSpec {
    fn default() -> Self {
        Self {
            kind: TargetKind::GrapheneosAdb,
            machine_name: default_machine_name(),
            adb_serial: None,
            android_user_id: 0,
            ssh_host: None,
            staging_subdir: default_staging_subdir(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryRule {
    #[serde(default)]
    pub mode: CategoryMode,
    #[serde(default)]
    pub collision_policy: CollisionPolicy,
    #[serde(default = "default_true")]
    pub include_attachments: bool,
    #[serde(default)]
    pub tapback_mode: TapbackMode,
}

impl Default for CategoryRule {
    fn default() -> Self {
        Self {
            mode: CategoryMode::Lossless,
            collision_policy: CollisionPolicy::SkipIdentical,
            include_attachments: true,
            tapback_mode: TapbackMode::AnnotateText,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Categories {
    #[serde(default)]
    pub media: CategoryRule,
    #[serde(default)]
    pub voice_memos: CategoryRule,
    #[serde(default = "default_upsert_rule")]
    pub contacts: CategoryRule,
    #[serde(default = "default_upsert_rule")]
    pub calendars: CategoryRule,
    #[serde(default = "default_upsert_rule")]
    pub messages: CategoryRule,
    #[serde(default = "default_upsert_rule")]
    pub calls: CategoryRule,
    #[serde(default = "default_upsert_rule")]
    pub apps: CategoryRule,
}

impl Default for Categories {
    fn default() -> Self {
        Self {
            media: CategoryRule::default(),
            voice_memos: CategoryRule::default(),
            contacts: default_upsert_rule(),
            calendars: default_upsert_rule(),
            messages: default_upsert_rule(),
            calls: default_upsert_rule(),
            apps: default_upsert_rule(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObtainiumAppSpec {
    pub package_id: String,
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fdroid_repo: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppMapping {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android: Option<ObtainiumAppSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nixos_package: Option<String>,
    #[serde(default)]
    pub migration_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferPolicy {
    #[serde(default = "default_schema")]
    pub schema: String,
    #[serde(default)]
    pub source: SourceSpec,
    #[serde(default)]
    pub target: TargetSpec,
    #[serde(default)]
    pub categories: Categories,
    #[serde(default)]
    pub app_mappings: BTreeMap<String, AppMapping>,
    #[serde(default = "default_true")]
    pub include_default_app_mappings: bool,
    #[serde(default = "default_non_claims")]
    pub non_claims: Vec<String>,
}

impl Default for TransferPolicy {
    fn default() -> Self {
        Self {
            schema: default_schema(),
            source: SourceSpec::default(),
            target: TargetSpec::default(),
            categories: Categories::default(),
            app_mappings: BTreeMap::new(),
            include_default_app_mappings: true,
            non_claims: default_non_claims(),
        }
    }
}

impl TransferPolicy {
    /// Merge curated default FOSS mappings underneath explicit policy overrides.
    pub fn effective_app_mappings(&self) -> BTreeMap<String, AppMapping> {
        let mut merged = if self.include_default_app_mappings {
            curated_default_app_mappings()
        } else {
            BTreeMap::new()
        };
        for (bundle_id, mapping) in &self.app_mappings {
            merged.insert(bundle_id.clone(), mapping.clone());
        }
        merged
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != POLICY_SCHEMA_V1 {
            bail!(
                "unsupported policy schema `{}` (expected `{POLICY_SCHEMA_V1}`)",
                self.schema
            );
        }
        if matches!(
            self.target.kind,
            TargetKind::MobileNixosSsh | TargetKind::OnixosTarget
        ) && self
            .target
            .ssh_host
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
        {
            bail!("target.ssh_host is required for mobile_nixos_ssh / onixos_target");
        }
        for req in REQUIRED_NON_CLAIMS {
            if !self.non_claims.iter().any(|c| c == req) {
                bail!("policy.non_claims is missing required boundary declaration `{req}`");
            }
        }
        Ok(())
    }
}

/// Load a policy from a `.ncl` file (via `nickel export --format json`) or a `.json` file.
pub fn load_policy(path: Option<&Path>) -> Result<TransferPolicy> {
    let Some(path) = path else {
        return Ok(TransferPolicy::default());
    };
    let json_bytes = if path.extension().and_then(|e| e.to_str()) == Some("ncl") {
        let output = Command::new("nickel")
            .arg("export")
            .arg("--format")
            .arg("json")
            .arg(path)
            .output()
            .with_context(|| format!("failed to invoke `nickel export` on {}", path.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "`nickel export` failed for {}:\n{}",
                path.display(),
                stderr.trim()
            );
        }
        output.stdout
    } else {
        fs::read(path).with_context(|| format!("failed to read policy {}", path.display()))?
    };

    let policy: TransferPolicy = serde_json::from_slice(&json_bytes)
        .with_context(|| format!("failed to decode transfer policy from {}", path.display()))?;
    policy.validate()?;
    Ok(policy)
}

/// Curated, privacy-first iOS bundle ID -> GrapheneOS (Obtainium) / Mobile NixOS mappings.
pub fn curated_default_app_mappings() -> BTreeMap<String, AppMapping> {
    let entries: &[(&str, &str, &str, &str, &str, Option<&str>, &str)] = &[
        (
            "org.whispersystems.signal",
            "Signal",
            "org.thoughtcrime.securesms",
            "Signal",
            "https://updates.signal.org/android/latest.json",
            Some("signal-desktop"),
            "Use Signal's encrypted backup or transfer flow for chat history.",
        ),
        (
            "im.vector.app",
            "Element",
            "im.vector.app",
            "Element",
            "https://github.com/element-hq/element-android",
            Some("element-desktop"),
            "Sign in with Matrix recovery key to restore E2EE rooms.",
        ),
        (
            "com.bitwarden.mobile",
            "Bitwarden",
            "com.x8bit.bitwarden",
            "Bitwarden",
            "https://github.com/bitwarden/android",
            Some("bitwarden-desktop"),
            "Sign in to your Bitwarden vault after installing.",
        ),
        (
            "ch.protonmail.protonmail",
            "Proton Mail",
            "ch.protonmail.android",
            "Proton Mail",
            "https://github.com/ProtonMail/android-mail",
            Some("protonmail-bridge"),
            "Sign in to Proton account after installing.",
        ),
        (
            "io.tailscale.ipn.ios",
            "Tailscale",
            "com.tailscale.ipn",
            "Tailscale",
            "https://f-droid.org/packages/com.tailscale.ipn/",
            Some("tailscale"),
            "Re-authenticate device node in Tailscale tailnet.",
        ),
        (
            "com.wireguard.ios",
            "WireGuard",
            "com.wireguard.android",
            "WireGuard",
            "https://f-droid.org/packages/com.wireguard.android/",
            Some("wireguard-tools"),
            "Re-import WireGuard tunnel configs from encrypted secrets.",
        ),
        (
            "net.mullvad.MullvadVPN",
            "Mullvad VPN",
            "net.mullvad.mullvadvpn",
            "Mullvad VPN",
            "https://github.com/mullvad/mullvadvpn-app",
            Some("mullvad-vpn"),
            "Sign in with Mullvad account number.",
        ),
        (
            "md.obsidian",
            "Obsidian",
            "md.obsidian",
            "Obsidian",
            "https://github.com/obsidianmd/obsidian-releases",
            Some("obsidian"),
            "Sync vaults via Syncthing or Obsidian Sync.",
        ),
        (
            "app.organicmaps",
            "Organic Maps",
            "app.organicmaps",
            "Organic Maps",
            "https://github.com/organicmaps/organicmaps",
            Some("gnome-maps"),
            "Download offline map regions after installing.",
        ),
        (
            "org.mozilla.ios.Firefox",
            "Firefox",
            "org.mozilla.firefox",
            "Firefox",
            "https://github.com/mozilla-mobile/firefox-android",
            Some("firefox"),
            "Enable Firefox Sync or export bookmarks.",
        ),
        (
            "com.apple.MobileSMS",
            "SMS Import / Export (GrapheneOS helper)",
            "com.github.tmo1.sms_ie",
            "SMS Import / Export",
            "https://github.com/tmo1/sms-ie",
            None,
            "Required on GrapheneOS to import messages.ndjson and calls.json.",
        ),
        (
            "com.apple.MobileAddressBook",
            "DAVx5 (CardDAV/CalDAV sync helper)",
            "at.bitfire.davdroid",
            "DAVx5",
            "https://f-droid.org/packages/at.bitfire.davdroid/",
            Some("vdirsyncer"),
            "Optional for repeatable CardDAV/CalDAV sync over adb reverse.",
        ),
    ];

    let mut map = BTreeMap::new();
    for (ios_id, display, pkg, name, url, nix_pkg, note) in entries {
        map.insert(
            (*ios_id).to_string(),
            AppMapping {
                display_name: (*display).to_string(),
                android: Some(ObtainiumAppSpec {
                    package_id: (*pkg).to_string(),
                    name: (*name).to_string(),
                    url: (*url).to_string(),
                    fdroid_repo: None,
                }),
                nixos_package: nix_pkg.map(|s| s.to_string()),
                migration_note: (*note).to_string(),
            },
        );
    }
    map
}

fn default_true() -> bool {
    true
}

fn default_schema() -> String {
    POLICY_SCHEMA_V1.to_string()
}

fn default_machine_name() -> String {
    "pixel-graphene".to_string()
}

fn default_staging_subdir() -> String {
    "onix-transfer".to_string()
}

fn default_upsert_rule() -> CategoryRule {
    CategoryRule {
        mode: CategoryMode::Lossless,
        collision_policy: CollisionPolicy::UpsertByUid,
        include_attachments: true,
        tapback_mode: TapbackMode::AnnotateText,
    }
}

fn default_non_claims() -> Vec<String> {
    REQUIRED_NON_CLAIMS.iter().map(|s| (*s).to_string()).collect()
}
