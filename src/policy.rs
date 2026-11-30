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
            "Element Classic",
            "im.vector.app",
            "Element Classic",
            "https://github.com/element-hq/element-android",
            Some("element-desktop"),
            "Sign in with Matrix recovery key to restore E2EE rooms.",
        ),
        (
            "io.element.elementx",
            "Element X",
            "io.element.android.x",
            "Element X",
            "https://github.com/element-hq/element-x-android",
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
            "com.8bit.bitwarden",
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
            "https://download.wireguard.com/android-client/",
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
            "com.logseq.logseq",
            "Logseq",
            "com.logseq.app",
            "Logseq",
            "https://github.com/logseq/logseq",
            Some("logseq"),
            "Sync Logseq graphs via Syncthing or git.",
        ),
        (
            "com.ld246.siyuan",
            "SiYuan",
            "org.b3log.siyuan",
            "SiYuan",
            "https://github.com/siyuan-note/siyuan",
            None,
            "Reconnect SiYuan sync repository.",
        ),
        (
            "com.anytypeio.anytype",
            "Anytype",
            "io.anytype.app",
            "Anytype",
            "https://github.com/anyproto/anytype-kotlin",
            None,
            "Sign in with Anytype recovery phrase.",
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
            "https://archive.mozilla.org/pub/fenix/releases/",
            Some("firefox"),
            "Enable Firefox Sync or export bookmarks.",
        ),
        (
            "org.mozilla.ios.Focus",
            "Firefox Focus",
            "org.mozilla.focus",
            "Firefox Focus",
            "https://archive.mozilla.org/pub/focus/releases/",
            Some("firefox"),
            "Stateless privacy browser.",
        ),
        (
            "com.duckduckgo.mobile.ios",
            "DuckDuckGo",
            "com.duckduckgo.mobile.android",
            "DuckDuckGo",
            "https://github.com/duckduckgo/Android",
            None,
            "Sync DuckDuckGo bookmarks/passwords if enabled.",
        ),
        (
            "ph.telegra.Telegraph",
            "Telegram (Direct APK)",
            "org.telegram.messenger.web",
            "Telegram",
            "https://telegram.org/android",
            Some("telegram-desktop"),
            "Sign in with phone number; cloud chats sync automatically.",
        ),
        (
            "org.zulip.Zulip",
            "Zulip",
            "com.zulipmobile",
            "Zulip",
            "https://github.com/zulip/zulip-flutter",
            Some("zulip"),
            "Sign in to your Zulip organization server.",
        ),
        (
            "G7YU7X7KRJ.SworIM",
            "Conversations (XMPP)",
            "eu.siacs.conversations",
            "Conversations",
            "https://f-droid.org/packages/eu.siacs.conversations/",
            None,
            "Android XMPP client replacing Monal; sign in with JID.",
        ),
        (
            "org.joinmastodon.app",
            "Mastodon",
            "org.joinmastodon.android",
            "Mastodon",
            "https://github.com/mastodon/mastodon-android",
            None,
            "Sign in to your Mastodon instance.",
        ),
        (
            "xyz.blueskyweb.app",
            "Bluesky",
            "xyz.blueskyweb.app",
            "Bluesky",
            "https://github.com/bluesky-social/social-app",
            None,
            "Sign in with Bluesky handle.",
        ),
        (
            "io.robbie.HomeAssistant",
            "Home Assistant (FOSS)",
            "io.homeassistant.companion.android.minimal",
            "Home Assistant",
            "https://github.com/home-assistant/android",
            None,
            "Connect to your Home Assistant server URL.",
        ),
        (
            "org.jellyfin.expo",
            "Jellyfin",
            "org.jellyfin.mobile",
            "Jellyfin",
            "https://github.com/jellyfin/jellyfin-android",
            Some("jellyfin-media-player"),
            "Connect to your Jellyfin media server.",
        ),
        (
            "io.rfk.shelfplayer",
            "Audiobookshelf",
            "com.audiobookshelf.app",
            "Audiobookshelf",
            "https://github.com/advplyr/audiobookshelf-app",
            None,
            "Connect to your Audiobookshelf server (replaces ShelfPlayer).",
        ),
        (
            "net.ichi2.anki",
            "AnkiDroid",
            "com.ichi2.anki",
            "AnkiDroid",
            "https://github.com/ankidroid/Anki-Android",
            Some("anki"),
            "Sign in to AnkiWeb to sync decks.",
        ),
        (
            "gvh.MeshtasticClient",
            "Meshtastic",
            "com.geeksville.mesh",
            "Meshtastic",
            "https://github.com/meshtastic/Meshtastic-Android",
            None,
            "Re-pair Bluetooth LoRa radio node.",
        ),
        (
            "io.heckel.ntfy",
            "ntfy",
            "io.heckel.ntfy",
            "ntfy",
            "https://f-droid.org/packages/io.heckel.ntfy/",
            Some("ntfy-sh"),
            "Re-subscribe to ntfy topics.",
        ),
        (
            "com.moonlight-stream.Moonlight",
            "Moonlight",
            "com.limelight",
            "Moonlight",
            "https://github.com/moonlight-stream/moonlight-android",
            Some("moonlight-qt"),
            "Re-pair with Sunshine host.",
        ),
        (
            "com.aircoookie.WLED",
            "WLED Native",
            "ca.cgagnier.wlednativeandroid",
            "WLED Native",
            "https://github.com/Moustachauve/WLED-App",
            None,
            "Auto-discovers WLED controllers on LAN.",
        ),
        (
            "io.bluewallet.bluewallet",
            "BlueWallet",
            "io.bluewallet.bluewallet",
            "BlueWallet",
            "https://github.com/BlueWallet/BlueWallet",
            None,
            "Restore wallet from offline seed backup.",
        ),
        (
            "au.com.shiftyjelly.podcasts",
            "Pocket Casts",
            "au.com.shiftyjelly.pocketcasts",
            "Pocket Casts",
            "https://github.com/Automattic/pocket-casts-android",
            None,
            "Sign in to sync podcast subscriptions.",
        ),
        (
            "com.ranchero.NetNewsWire.iOS",
            "Feeder (RSS)",
            "com.nononsenseapps.feeder",
            "Feeder",
            "https://f-droid.org/packages/com.nononsenseapps.feeder/",
            None,
            "Import OPML feed list from NetNewsWire.",
        ),
        (
            "app.ish.iSH",
            "Termux",
            "com.termux",
            "Termux",
            "https://github.com/termux/termux-app",
            None,
            "Android terminal environment replacing iSH / a-Shell.",
        ),
        (
            "io.anuke.mindustry",
            "Mindustry",
            "io.anuke.mindustry",
            "Mindustry",
            "https://f-droid.org/packages/io.anuke.mindustry/",
            Some("mindustry"),
            "Export/import campaign save if desired.",
        ),
        (
            "com.shatteredpixel.shatteredpixeldungeon.apple",
            "Shattered Pixel Dungeon",
            "com.shatteredpixel.shatteredpixeldungeon",
            "Shattered Pixel Dungeon",
            "https://github.com/00-Evan/shattered-pixel-dungeon",
            None,
            "Official GitHub APK.",
        ),
        (
            "com.apple.MobileSMS",
            "SMS Import / Export (GrapheneOS helper)",
            "com.github.tmo1.sms_ie",
            "SMS Import / Export",
            "https://github.com/tmo1/sms-ie",
            None,
            "Required on GrapheneOS to import messages-sms-ie-v2.zip.",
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
