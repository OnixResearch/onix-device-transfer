// SPDX-License-Identifier: GPL-3.0-or-later
//! Declarative, lockfile-pinned, SHA-256-verified Android / GrapheneOS app management:
//!   - `onix-transfer apps snapshot`: capture currently installed 3rd-party packages & versions
//!   - `onix-transfer apps lock`: resolve `apps.ncl` -> deterministic `apps.lock.json` (+ APK cache)
//!   - `onix-transfer apps apply`: idempotently verify & install locked APKs over ADB

use anyhow::{Context, Result, bail};
use clap::{Args as ClapArgs, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const APPS_MANIFEST_SCHEMA_V1: &str = "onix_android_apps_v1";
pub const APPS_LOCK_SCHEMA_V1: &str = "onix-android-apps-lock-v1";
pub const APPS_SNAPSHOT_SCHEMA_V1: &str = "onix-android-apps-snapshot-v1";

#[derive(ClapArgs, Debug)]
pub struct Args {
    #[command(subcommand)]
    pub command: AppsCommand,
}

#[derive(Subcommand, Debug)]
pub enum AppsCommand {
    /// Snapshot installed 3rd-party packages (versionName, versionCode, installer, APK split paths)
    Snapshot(SnapshotArgs),
    /// Resolve a declarative apps.ncl / apps.json manifest into a pinned apps.lock.json
    Lock(LockArgs),
    /// Idempotently verify SHA-256 digests and install locked APKs onto a GrapheneOS / Android device
    Apply(ApplyArgs),
}

#[derive(ClapArgs, Debug)]
pub struct SnapshotArgs {
    /// Target ADB device serial
    #[arg(long, short = 's')]
    pub serial: Option<String>,

    /// Android / GrapheneOS user profile ID (0 = Owner)
    #[arg(long, default_value_t = 0)]
    pub user: u32,

    /// Optional output path for the deterministic JSON snapshot
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,

    /// Emit machine-readable JSON to stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(ClapArgs, Debug)]
pub struct LockArgs {
    /// Declarative app manifest (.ncl or .json)
    #[arg(long)]
    pub manifest: PathBuf,

    /// Output lockfile path (apps.lock.json)
    #[arg(long, short = 'o')]
    pub out: PathBuf,

    /// Optional content-addressed APK cache directory (<dir>/<sha256[..2]>/<sha256>.apk)
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,

    /// Optional ADB serial of a donor device (e.g. Titan 2) for `adb_donor` apps
    #[arg(long)]
    pub donor_serial: Option<String>,

    /// Skip downloading APKs (resolve URLs only; leaves sha256 empty unless upstream publishes one)
    #[arg(long)]
    pub no_fetch: bool,

    /// Optional path to also emit Obtainium import JSON
    #[arg(long)]
    pub emit_obtainium: Option<PathBuf>,

    /// Optional path to also emit OnixOS `android-apps-snippet.ncl`
    #[arg(long)]
    pub emit_nickel: Option<PathBuf>,

    /// Emit machine-readable JSON summary
    #[arg(long)]
    pub json: bool,
}

#[derive(ClapArgs, Debug)]
pub struct ApplyArgs {
    /// Pinned lockfile path (apps.lock.json)
    #[arg(long)]
    pub lock: PathBuf,

    /// Target ADB device serial
    #[arg(long, short = 's')]
    pub serial: Option<String>,

    /// Android user profile override (default from lockfile)
    #[arg(long)]
    pub user: Option<u32>,

    /// Content-addressed APK cache directory (checked before downloading)
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,

    /// Never access the network; require all missing APKs to exist in --cache-dir
    #[arg(long)]
    pub offline: bool,

    /// Re-install even when installed versionCode already matches lockfile
    #[arg(long)]
    pub force: bool,

    /// For missing `play_store` entries, open Play Store (`market://details?id=...`) on the device
    #[arg(long)]
    pub open_play_missing: bool,

    /// Plan only; do not install any APKs
    #[arg(long)]
    pub dry_run: bool,

    /// Emit machine-readable JSON report
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppSourceKind {
    GithubRelease,
    Fdroid,
    MozillaArchive,
    SignalDirect,
    DirectUrl,
    AdbDonor,
    PlayStore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSource {
    pub kind: AppSourceKind,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub prefer_patterns: Vec<String>,
    #[serde(default = "default_exclude_patterns")]
    pub exclude_patterns: Vec<String>,
    #[serde(default)]
    pub include_prereleases: bool,
    #[serde(default)]
    pub fdroid_package: Option<String>,
    #[serde(default = "default_fdroid_repo")]
    pub fdroid_repo: String,
    #[serde(default)]
    pub mozilla_product: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub url_regex: Option<String>,
    #[serde(default)]
    pub donor_serial: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSpec {
    pub name: String,
    pub source: AppSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obtainium_url: Option<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppManifest {
    #[serde(default = "default_manifest_schema")]
    pub schema: String,
    #[serde(default = "default_machine_name")]
    pub machine_name: String,
    #[serde(default)]
    pub target_user_id: u32,
    #[serde(default = "default_abi")]
    pub abi: String,
    pub apps: BTreeMap<String, AppSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedApkArtifact {
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub sha256: String,
    pub size_bytes: u64,
    pub cache_relpath: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedApp {
    pub package_id: String,
    pub name: String,
    pub source_kind: AppSourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obtainium_url: Option<String>,
    pub artifacts: Vec<LockedApkArtifact>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLockfile {
    pub schema: String,
    pub machine_name: String,
    pub target_user_id: u32,
    pub abi: String,
    pub apps: BTreeMap<String, LockedApp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePackageState {
    pub package_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installer_package: Option<String>,
    pub apk_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSnapshot {
    pub schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_fingerprint: Option<String>,
    pub android_user_id: u32,
    pub package_count: usize,
    pub packages: Vec<DevicePackageState>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppApplyItem {
    pub package_id: String,
    pub name: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppApplyReport {
    pub schema: String,
    pub user_id: u32,
    pub dry_run: bool,
    pub installed: usize,
    pub skipped_identical: usize,
    pub would_install: usize,
    pub play_store_missing: usize,
    pub failed: usize,
    pub items: Vec<AppApplyItem>,
}

fn default_manifest_schema() -> String {
    APPS_MANIFEST_SCHEMA_V1.to_string()
}

fn default_machine_name() -> String {
    "pixel-graphene".to_string()
}

fn default_abi() -> String {
    "arm64-v8a".to_string()
}

fn default_fdroid_repo() -> String {
    "https://f-droid.org/repo".to_string()
}

fn default_exclude_patterns() -> Vec<String> {
    vec![
        "debug".into(),
        "x86".into(),
        "armeabi".into(),
        "wear".into(),
        "tv".into(),
        "car".into(),
        "auto".into(),
    ]
}

pub fn load_app_manifest(path: &Path) -> Result<AppManifest> {
    let bytes = if path.extension().and_then(|e| e.to_str()) == Some("ncl") {
        let out = Command::new("nickel")
            .args(["export", "--format", "json"])
            .arg(path)
            .output()
            .with_context(|| format!("failed to run `nickel export` on {}", path.display()))?;
        if !out.status.success() {
            bail!(
                "`nickel export` failed for {}:\n{}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        out.stdout
    } else {
        fs::read(path).with_context(|| format!("failed to read {}", path.display()))?
    };
    let manifest: AppManifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse app manifest {}", path.display()))?;
    if manifest.schema != APPS_MANIFEST_SCHEMA_V1 {
        bail!(
            "unsupported app manifest schema `{}` (expected `{APPS_MANIFEST_SCHEMA_V1}`)",
            manifest.schema
        );
    }
    Ok(manifest)
}

pub fn load_app_lockfile(path: &Path) -> Result<AppLockfile> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let lock: AppLockfile = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse app lockfile {}", path.display()))?;
    if lock.schema != APPS_LOCK_SCHEMA_V1 {
        bail!(
            "unsupported app lockfile schema `{}` (expected `{APPS_LOCK_SCHEMA_V1}`)",
            lock.schema
        );
    }
    Ok(lock)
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
            "`adb shell {script}` failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).replace('\r', ""))
}

fn curl_get_text(url: &str) -> Result<String> {
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--retry",
            "3",
            "--connect-timeout",
            "20",
            "-A",
            "onix-device-transfer/0.1",
            url,
        ])
        .output()
        .with_context(|| format!("failed to invoke `curl` for {url}"))?;
    if !out.status.success() {
        bail!(
            "`curl` failed for {url} ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn curl_download_file(url: &str, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--retry",
            "3",
            "--connect-timeout",
            "20",
            "-A",
            "onix-device-transfer/0.1",
            "-o",
        ])
        .arg(dest)
        .arg(url)
        .output()
        .with_context(|| format!("failed to invoke `curl` to download {url}"))?;
    if !out.status.success() {
        let _ = fs::remove_file(dest);
        bail!(
            "`curl` download failed for {url} ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub fn hash_and_validate_apk(path: &Path) -> Result<(String, u64)> {
    let file = File::open(path)
        .with_context(|| format!("failed to open APK {}", path.display()))?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut first = [0u8; 4];
    reader
        .read_exact(&mut first)
        .with_context(|| format!("APK {} is truncated (<4 bytes)", path.display()))?;
    if &first != b"PK\x03\x04" {
        bail!(
            "file {} is not a valid APK/ZIP archive (bad magic {:02x?})",
            path.display(),
            first
        );
    }
    let mut sha = Sha256::new();
    sha.update(first);
    let mut size: u64 = 4;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hex::encode(sha.finalize()), size))
}

/// Pure parser for Android `dumpsys package <pkg>` metadata lines.
pub fn parse_dumpsys_package(pkg: &str, stdout: &str) -> (Option<String>, Option<i64>, Option<String>) {
    let mut version_name = None;
    let mut version_code = None;
    let mut installer = None;
    let _ = pkg;
    for raw in stdout.lines() {
        let line = raw.trim();
        if version_code.is_none() {
            if let Some(rest) = line.strip_prefix("versionCode=") {
                let digits: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '-')
                    .collect();
                if let Ok(v) = digits.parse::<i64>() {
                    version_code = Some(v);
                }
            }
        }
        if version_name.is_none() {
            if let Some(rest) = line.strip_prefix("versionName=") {
                let v = rest.trim();
                if !v.is_empty() {
                    version_name = Some(v.to_string());
                }
            }
        }
        if installer.is_none() {
            if let Some(rest) = line.strip_prefix("installerPackageName=") {
                let v = rest.trim();
                if !v.is_empty() && v != "null" {
                    installer = Some(v.to_string());
                }
            }
        }
    }
    (version_name, version_code, installer)
}

fn query_device_package(serial: Option<&str>, pkg: &str) -> Result<DevicePackageState> {
    let dump = adb_shell(serial, &format!("dumpsys package {pkg}"))?;
    let (version_name, version_code, installer_package) = parse_dumpsys_package(pkg, &dump);
    let paths_out = adb_shell(serial, &format!("pm path {pkg}")).unwrap_or_default();
    let apk_paths: Vec<String> = paths_out
        .lines()
        .filter_map(|l| l.trim().strip_prefix("package:").map(|s| s.to_string()))
        .collect();
    Ok(DevicePackageState {
        package_id: pkg.to_string(),
        version_name,
        version_code,
        installer_package,
        apk_paths,
    })
}

fn list_installed_packages(serial: Option<&str>, user_id: u32, third_party_only: bool) -> Result<BTreeSet<String>> {
    let flag = if third_party_only { " -3" } else { "" };
    let out = adb_shell(serial, &format!("pm list packages --user {user_id}{flag}"))?;
    Ok(out
        .lines()
        .filter_map(|l| l.trim().strip_prefix("package:").map(|s| s.to_string()))
        .collect())
}

fn run_snapshot(args: SnapshotArgs) -> Result<()> {
    let serial = args.serial.as_deref();
    let model = adb_shell(serial, "getprop ro.product.model")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let fp = adb_shell(serial, "getprop ro.build.fingerprint")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let pkgs = list_installed_packages(serial, args.user, true)?;
    let mut packages = Vec::with_capacity(pkgs.len());
    for pkg in pkgs {
        packages.push(query_device_package(serial, &pkg)?);
    }

    let snapshot = AppSnapshot {
        schema: APPS_SNAPSHOT_SCHEMA_V1.to_string(),
        device_model: model,
        os_fingerprint: fp,
        android_user_id: args.user,
        package_count: packages.len(),
        packages,
    };

    let mut json_bytes = serde_json::to_vec_pretty(&snapshot)?;
    json_bytes.push(b'\n');

    if let Some(out_path) = &args.out {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(out_path, &json_bytes)?;
    }

    if args.json || args.out.is_none() {
        print!("{}", String::from_utf8_lossy(&json_bytes));
    } else if let Some(out_path) = &args.out {
        println!(
            "Captured {} installed 3rd-party packages (user {}) -> {}",
            snapshot.package_count,
            snapshot.android_user_id,
            out_path.display()
        );
    }
    Ok(())
}

fn curl_effective_url(url: &str) -> Result<String> {
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--retry",
            "3",
            "--connect-timeout",
            "20",
            "-A",
            "onix-device-transfer/0.1",
            "-o",
            "/dev/null",
            "-w",
            "%{url_effective}",
            url,
        ])
        .output()
        .with_context(|| format!("failed to invoke `curl` for {url}"))?;
    if !out.status.success() {
        bail!(
            "`curl` failed for {url} ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Extract `.apk` download hrefs from GitHub's `/releases/latest` redirect and
/// `/releases/expanded_assets/<tag>` HTML pages so locking never hits GitHub's
/// 60 req/hr unauthenticated REST API limit and handles repo renames + alpha-heavy feeds.
fn resolve_github_release(
    repo: &str,
    abi: &str,
    prefer_patterns: &[String],
    exclude_patterns: &[String],
    include_prereleases: bool,
) -> Result<(String, String, String)> {
    let mut resolved_repo = repo.to_string();
    let mut tags: Vec<String> = Vec::new();

    let try_tags = |resolved_repo: &str, tags: &[String]| -> Option<(String, String, String)> {
        let dl_prefix = format!("/{resolved_repo}/releases/download/");
        for tag in tags {
            let assets_url =
                format!("https://github.com/{resolved_repo}/releases/expanded_assets/{tag}");
            let Ok(ahtml) = curl_get_text(&assets_url) else {
                continue;
            };
            let mut apks: Vec<String> = Vec::new();
            let mut scan = ahtml.as_str();
            while let Some(pos) = scan.find(&dl_prefix) {
                let after = &scan[pos..];
                if let Some(end) = after.find('"') {
                    let href = &after[..end];
                    if href.ends_with(".apk") && !apks.iter().any(|x| x == href) {
                        apks.push(href.to_string());
                    }
                    scan = &after[end..];
                } else {
                    break;
                }
            }
            if apks.is_empty() {
                continue;
            }
            let abi_l = abi.to_ascii_lowercase();
            let best = apks
                .into_iter()
                .max_by_key(|href| {
                    let fname = href.rsplit('/').next().unwrap_or(href).to_ascii_lowercase();
                    let mut score: i32 = 0;
                    for (idx, pat) in prefer_patterns.iter().enumerate() {
                        if fname.contains(&pat.to_ascii_lowercase()) {
                            score += 100 - (idx as i32 * 10);
                        }
                    }
                    if fname.contains(&abi_l) || fname.contains("aarch64") {
                        score += 30;
                    } else if fname.contains("universal") {
                        score += 20;
                    }
                    for ex in exclude_patterns {
                        if fname.contains(&ex.to_ascii_lowercase()) {
                            score -= 50;
                        }
                    }
                    score
                })
                .unwrap();
            let fname = best.rsplit('/').next().unwrap_or("app.apk").to_string();
            return Some((format!("https://github.com{best}"), fname, tag.clone()));
        }
        None
    };

    // 1. Try `/releases/latest` redirect first (canonical renamed repo + latest stable tag).
    if !include_prereleases {
        if let Ok(eff) = curl_effective_url(&format!("https://github.com/{repo}/releases/latest")) {
            if let Some(rest) = eff.strip_prefix("https://github.com/") {
                if let Some((r, tag)) = rest.split_once("/releases/tag/") {
                    if !r.is_empty() && !tag.is_empty() && !tag.contains('/') {
                        resolved_repo = r.to_string();
                        tags.push(tag.to_string());
                        if let Some(found) = try_tags(&resolved_repo, &tags) {
                            return Ok(found);
                        }
                    }
                }
            }
        }
    }

    // 2. Fallback: scan `/releases` HTML (handles prereleases & repos whose latest tag is iOS/desktop-only).
    let releases_url = format!("https://github.com/{resolved_repo}/releases");
    let html = curl_get_text(&releases_url)?;
    let needle = "/releases/tag/";
    let mut rest = html.as_str();
    let mut fallback_tags: Vec<String> = Vec::new();
    while let Some(pos) = rest.find(needle) {
        let before = &rest[..pos];
        let after = &rest[pos + needle.len()..];
        if let (Some(qstart), Some(qend)) = (before.rfind("href=\"/"), after.find('"')) {
            let candidate_repo = &before[qstart + 7..];
            let tag = &after[..qend];
            if candidate_repo.matches('/').count() == 1
                && !tag.is_empty()
                && !tag.contains('/')
            {
                let tag_l = tag.to_ascii_lowercase();
                let is_pre = tag_l.contains("alpha")
                    || tag_l.contains("rc")
                    || (!include_prereleases && tag_l.contains("beta"));
                if !is_pre {
                    resolved_repo = candidate_repo.to_string();
                    if !tags.iter().any(|t| t == tag) && !fallback_tags.iter().any(|t| t == tag) {
                        fallback_tags.push(tag.to_string());
                        if fallback_tags.len() >= 10 {
                            break;
                        }
                    }
                }
            }
            rest = &after[qend..];
        } else {
            rest = after;
        }
    }

    if let Some(found) = try_tags(&resolved_repo, &fallback_tags) {
        return Ok(found);
    }
    bail!("no matching .apk release asset found for GitHub repo `{repo}` (resolved `{resolved_repo}`)")
}

fn resolve_fdroid(pkg: &str, repo_base: &str) -> Result<(String, String, String, Option<i64>)> {
    let api_url = format!("https://f-droid.org/api/v1/packages/{pkg}");
    let body = curl_get_text(&api_url)?;
    let val: serde_json::Value = serde_json::from_str(&body)?;
    let suggested = val.get("suggestedVersionCode").and_then(|v| v.as_i64());
    let packages = val.get("packages").and_then(|v| v.as_array());
    let (ver_code, ver_name) = if let Some(pkgs) = packages {
        // When multiple versionCodes share the top versionName (multi-ABI builds on F-Droid),
        // the highest versionCode in the group is typically arm64-v8a / newer ABI.
        let top_ver_name = pkgs
            .first()
            .and_then(|p| p.get("versionName"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let best_code = pkgs
            .iter()
            .filter(|p| p.get("versionName").and_then(|v| v.as_str()) == Some(top_ver_name.as_str()))
            .filter_map(|p| p.get("versionCode").and_then(|v| v.as_i64()))
            .max()
            .or(suggested)
            .ok_or_else(|| anyhow::anyhow!("no versionCode found in F-Droid API for {pkg}"))?;
        (best_code, top_ver_name)
    } else if let Some(vc) = suggested {
        (vc, vc.to_string())
    } else {
        bail!("F-Droid API returned no packages for {pkg}");
    };
    let base = repo_base.trim_end_matches('/');
    let fname = format!("{pkg}_{ver_code}.apk");
    Ok((format!("{base}/{fname}"), fname, ver_name, Some(ver_code)))
}

fn resolve_mozilla(product: &str, abi: &str) -> Result<(String, String, String)> {
    let body = curl_get_text("https://product-details.mozilla.org/1.0/mobile_versions.json")?;
    let val: serde_json::Value = serde_json::from_str(&body)?;
    let ver = val
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("Mozilla mobile_versions.json missing `version`"))?
        .to_string();
    let fname = format!("{product}-{ver}.multi.android-{abi}.apk");
    let url = format!(
        "https://archive.mozilla.org/pub/{product}/releases/{ver}/android/{product}-{ver}-android-{abi}/{fname}"
    );
    Ok((url, fname, ver))
}

fn resolve_signal() -> Result<(String, String, String, Option<i64>, Option<String>)> {
    let body = curl_get_text("https://updates.signal.org/android/latest.json")?;
    let val: serde_json::Value = serde_json::from_str(&body)?;
    let url = val
        .get("url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("Signal latest.json missing `url`"))?
        .to_string();
    let fname = url.rsplit('/').next().unwrap_or("signal.apk").to_string();
    let ver = val
        .get("versionName")
        .and_then(|v| v.as_str())
        .unwrap_or("latest")
        .to_string();
    let vc = val.get("versionCode").and_then(|v| v.as_i64());
    let sha = val
        .get("sha256sum")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());
    Ok((url, fname, ver, vc, sha))
}

fn resolve_direct_url(url: &str, url_regex: Option<&str>, pkg: &str) -> Result<(String, String, String)> {
    if let Some(substr_suffix) = url_regex {
        // Fetch HTML directory listing and select lexicographically latest matching `.apk` href.
        let html = curl_get_text(url)?;
        let mut matches: Vec<String> = Vec::new();
        for token in html.split('"') {
            if token.ends_with(".apk") && token.contains(substr_suffix) && !token.contains('/') {
                matches.push(token.to_string());
            }
        }
        matches.sort();
        matches.dedup();
        let best = matches
            .pop()
            .ok_or_else(|| anyhow::anyhow!("no APK matching `{substr_suffix}` found at {url}"))?;
        let full = format!("{}/{}", url.trim_end_matches('/'), best);
        let ver = best
            .trim_end_matches(".apk")
            .rsplit('-')
            .next()
            .unwrap_or("latest")
            .to_string();
        Ok((full, best, ver))
    } else {
        let fname = url
            .rsplit('/')
            .next()
            .filter(|s| s.ends_with(".apk"))
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{pkg}.apk"));
        Ok((url.to_string(), fname, "latest".to_string()))
    }
}

fn store_in_cache(src: &Path, cache_dir: &Path, sha256: &str) -> Result<String> {
    let rel = format!("{}/{sha256}.apk", &sha256[..2]);
    let dst = cache_dir.join(&rel);
    if !dst.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, &dst)?;
    }
    Ok(rel)
}

fn run_lock(args: LockArgs) -> Result<()> {
    let manifest = load_app_manifest(&args.manifest)?;
    let tmp_dir = tempfile::TempDir::new()?;
    let cache_dir = args.cache_dir.as_deref();
    if let Some(cd) = cache_dir {
        fs::create_dir_all(cd)?;
    }

    let mut locked_apps = BTreeMap::new();
    let mut obtainium_entries = Vec::new();
    let mut nickel_entries = Vec::new();

    for (pkg, spec) in &manifest.apps {
        if let Some(obt_url) = &spec.obtainium_url {
            obtainium_entries.push(serde_json::json!({
                "id": pkg,
                "url": obt_url,
                "author": "onix-device-transfer",
                "name": spec.name,
                "additionalSettings": "{}",
            }));
            nickel_entries.push(format!(
                "  \"{}\" = {{\n    name = \"{}\",\n    url = \"{}\",\n  }},",
                pkg,
                spec.name.replace('"', "\\\""),
                obt_url.replace('"', "\\\"")
            ));
        }

        match spec.source.kind {
            AppSourceKind::PlayStore => {
                locked_apps.insert(
                    pkg.clone(),
                    LockedApp {
                        package_id: pkg.clone(),
                        name: spec.name.clone(),
                        source_kind: AppSourceKind::PlayStore,
                        version: None,
                        version_code: None,
                        signer_sha256: spec.signer_sha256.clone(),
                        obtainium_url: spec.obtainium_url.clone(),
                        artifacts: Vec::new(),
                        note: spec.note.clone(),
                    },
                );
            }
            AppSourceKind::AdbDonor => {
                let donor = args
                    .donor_serial
                    .as_deref()
                    .or(spec.source.donor_serial.as_deref());
                let state = query_device_package(donor, pkg)?;
                if state.apk_paths.is_empty() {
                    bail!("package `{pkg}` not found on ADB donor device");
                }
                let mut artifacts = Vec::new();
                for (idx, rpath) in state.apk_paths.iter().enumerate() {
                    let base = Path::new(rpath)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("base.apk");
                    let fname = format!("{idx:02}_{base}");
                    let local_tmp = tmp_dir.path().join(format!("{pkg}_{fname}"));
                    let p = adb_cmd(donor)
                        .arg("pull")
                        .arg(rpath)
                        .arg(&local_tmp)
                        .output()?;
                    if !p.status.success() {
                        bail!(
                            "failed to pull {rpath} from donor device: {}",
                            String::from_utf8_lossy(&p.stderr).trim()
                        );
                    }
                    let (sha256, size_bytes) = hash_and_validate_apk(&local_tmp)?;
                    let cache_relpath = if let Some(cd) = cache_dir {
                        store_in_cache(&local_tmp, cd, &sha256)?
                    } else {
                        format!("{}/{sha256}.apk", &sha256[..2])
                    };
                    artifacts.push(LockedApkArtifact {
                        filename: fname,
                        url: None,
                        sha256,
                        size_bytes,
                        cache_relpath,
                    });
                }
                locked_apps.insert(
                    pkg.clone(),
                    LockedApp {
                        package_id: pkg.clone(),
                        name: spec.name.clone(),
                        source_kind: AppSourceKind::AdbDonor,
                        version: state.version_name,
                        version_code: state.version_code,
                        signer_sha256: spec.signer_sha256.clone(),
                        obtainium_url: spec.obtainium_url.clone(),
                        artifacts,
                        note: spec.note.clone(),
                    },
                );
            }
            _ => {
                let (url, fname, ver, ver_code, expected_sha): (
                    String,
                    String,
                    String,
                    Option<i64>,
                    Option<String>,
                ) = match spec.source.kind {
                    AppSourceKind::GithubRelease => {
                        let repo = spec
                            .source
                            .repo
                            .as_deref()
                            .ok_or_else(|| anyhow::anyhow!("{pkg}: github_release requires `repo`"))?;
                        let (u, f, v) = resolve_github_release(
                            repo,
                            &manifest.abi,
                            &spec.source.prefer_patterns,
                            &spec.source.exclude_patterns,
                            spec.source.include_prereleases,
                        )?;
                        (u, f, v, None, None)
                    }
                    AppSourceKind::Fdroid => {
                        let fpkg = spec.source.fdroid_package.as_deref().unwrap_or(pkg);
                        let (u, f, v, vc) = resolve_fdroid(fpkg, &spec.source.fdroid_repo)?;
                        (u, f, v, vc, None)
                    }
                    AppSourceKind::MozillaArchive => {
                        let prod = spec
                            .source
                            .mozilla_product
                            .as_deref()
                            .ok_or_else(|| anyhow::anyhow!("{pkg}: mozilla_archive requires `mozilla_product`"))?;
                        let (u, f, v) = resolve_mozilla(prod, &manifest.abi)?;
                        (u, f, v, None, None)
                    }
                    AppSourceKind::SignalDirect => resolve_signal()?,
                    AppSourceKind::DirectUrl => {
                        let u = spec
                            .source
                            .url
                            .as_deref()
                            .ok_or_else(|| anyhow::anyhow!("{pkg}: direct_url requires `url`"))?;
                        let (resolved, f, v) =
                            resolve_direct_url(u, spec.source.url_regex.as_deref(), pkg)?;
                        (resolved, f, v, None, None)
                    }
                    AppSourceKind::AdbDonor | AppSourceKind::PlayStore => unreachable!(),
                };

                let (sha256, size_bytes, cache_relpath) = if args.no_fetch {
                    let s = expected_sha.unwrap_or_default();
                    let rel = if s.len() >= 2 {
                        format!("{}/{s}.apk", &s[..2])
                    } else {
                        String::new()
                    };
                    (s, 0, rel)
                } else {
                    let local_tmp = tmp_dir.path().join(format!("{pkg}.apk"));
                    curl_download_file(&url, &local_tmp)?;
                    let (sha, size) = hash_and_validate_apk(&local_tmp)?;
                    if let Some(exp) = &expected_sha {
                        if sha != *exp {
                            bail!(
                                "upstream SHA-256 mismatch for {pkg}: expected {exp}, got {sha}"
                            );
                        }
                    }
                    let rel = if let Some(cd) = cache_dir {
                        store_in_cache(&local_tmp, cd, &sha)?
                    } else {
                        format!("{}/{sha}.apk", &sha[..2])
                    };
                    (sha, size, rel)
                };

                locked_apps.insert(
                    pkg.clone(),
                    LockedApp {
                        package_id: pkg.clone(),
                        name: spec.name.clone(),
                        source_kind: spec.source.kind.clone(),
                        version: Some(ver),
                        version_code: ver_code,
                        signer_sha256: spec.signer_sha256.clone(),
                        obtainium_url: spec.obtainium_url.clone(),
                        artifacts: vec![LockedApkArtifact {
                            filename: fname,
                            url: Some(url),
                            sha256,
                            size_bytes,
                            cache_relpath,
                        }],
                        note: spec.note.clone(),
                    },
                );
            }
        }
    }

    let lockfile = AppLockfile {
        schema: APPS_LOCK_SCHEMA_V1.to_string(),
        machine_name: manifest.machine_name,
        target_user_id: manifest.target_user_id,
        abi: manifest.abi,
        apps: locked_apps,
    };

    if let Some(parent) = args.out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut lock_bytes = serde_json::to_vec_pretty(&lockfile)?;
    lock_bytes.push(b'\n');
    fs::write(&args.out, &lock_bytes)?;

    if let Some(obt_path) = &args.emit_obtainium {
        let mut b = serde_json::to_vec_pretty(&serde_json::json!({ "apps": obtainium_entries }))?;
        b.push(b'\n');
        fs::write(obt_path, b)?;
    }
    if let Some(ncl_path) = &args.emit_nickel {
        let content = format!(
            "# Generated by `onix-transfer apps lock`.\n{{\n{}\n}}\n",
            nickel_entries.join("\n")
        );
        fs::write(ncl_path, content)?;
    }

    if args.json {
        print!("{}", String::from_utf8_lossy(&lock_bytes));
    } else {
        println!(
            "Locked {} apps -> {}",
            lockfile.apps.len(),
            args.out.display()
        );
    }
    Ok(())
}

fn run_apply(args: ApplyArgs) -> Result<()> {
    let lock = load_app_lockfile(&args.lock)?;
    let serial = args.serial.as_deref();
    let user_id = args.user.unwrap_or(lock.target_user_id);

    let installed_pkgs = list_installed_packages(serial, user_id, false)?;
    let tmp_dir = tempfile::TempDir::new()?;

    let mut installed = 0usize;
    let mut skipped_identical = 0usize;
    let mut would_install = 0usize;
    let mut play_store_missing = 0usize;
    let mut failed = 0usize;
    let mut items = Vec::new();

    for (pkg, app) in &lock.apps {
        let is_present = installed_pkgs.contains(pkg);

        if app.source_kind == AppSourceKind::PlayStore {
            if is_present {
                skipped_identical += 1;
                items.push(AppApplyItem {
                    package_id: pkg.clone(),
                    name: app.name.clone(),
                    status: "skipped_identical".into(),
                    detail: Some("installed (play_store)".into()),
                });
            } else {
                play_store_missing += 1;
                let mut detail = "missing (install via Sandboxed Play Store)".to_string();
                if args.open_play_missing && !args.dry_run {
                    let _ = adb_shell(
                        serial,
                        &format!(
                            "am start --user {user_id} -a android.intent.action.VIEW -d 'market://details?id={pkg}'"
                        ),
                    );
                    detail = "opened Play Store page on device".to_string();
                }
                items.push(AppApplyItem {
                    package_id: pkg.clone(),
                    name: app.name.clone(),
                    status: "play_store_missing".into(),
                    detail: Some(detail),
                });
            }
            continue;
        }

        if is_present && !args.force {
            let state = query_device_package(serial, pkg)?;
            let matches = match (app.version_code, state.version_code) {
                (Some(want), Some(have)) => have >= want,
                (None, _) => true,
                (Some(_), None) => false,
            };
            if matches {
                skipped_identical += 1;
                items.push(AppApplyItem {
                    package_id: pkg.clone(),
                    name: app.name.clone(),
                    status: "skipped_identical".into(),
                    detail: Some(format!(
                        "already installed (version={:?}, versionCode={:?})",
                        state.version_name, state.version_code
                    )),
                });
                continue;
            }
        }

        if args.dry_run {
            would_install += 1;
            items.push(AppApplyItem {
                package_id: pkg.clone(),
                name: app.name.clone(),
                status: "would_install".into(),
                detail: Some(format!("{} APK artifact(s)", app.artifacts.len())),
            });
            continue;
        }

        if app.artifacts.is_empty() {
            failed += 1;
            items.push(AppApplyItem {
                package_id: pkg.clone(),
                name: app.name.clone(),
                status: "failed".into(),
                detail: Some("lockfile entry has no APK artifacts".into()),
            });
            continue;
        }

        let mut local_paths: Vec<PathBuf> = Vec::new();
        let mut prep_err: Option<String> = None;

        for (idx, art) in app.artifacts.iter().enumerate() {
            let cached = args
                .cache_dir
                .as_ref()
                .map(|cd| cd.join(&art.cache_relpath))
                .filter(|p| p.is_file());
            let path = if let Some(cp) = cached {
                cp
            } else if args.offline {
                prep_err = Some(format!(
                    "offline mode: cached APK `{}` not found in --cache-dir",
                    art.cache_relpath
                ));
                break;
            } else if let Some(url) = &art.url {
                let dl_path = tmp_dir.path().join(format!("{pkg}_{idx:02}.apk"));
                if let Err(e) = curl_download_file(url, &dl_path) {
                    prep_err = Some(format!("download failed: {e}"));
                    break;
                }
                if let Some(cd) = &args.cache_dir {
                    if !art.sha256.is_empty() {
                        let _ = store_in_cache(&dl_path, cd, &art.sha256);
                    }
                }
                dl_path
            } else {
                prep_err = Some(format!(
                    "artifact `{}` has no URL and was not found in --cache-dir",
                    art.filename
                ));
                break;
            };

            match hash_and_validate_apk(&path) {
                Ok((actual_sha, _)) => {
                    if !art.sha256.is_empty() && actual_sha != art.sha256.to_ascii_lowercase() {
                        prep_err = Some(format!(
                            "SHA-256 verification failed for {}: expected {}, got {}",
                            art.filename, art.sha256, actual_sha
                        ));
                        break;
                    }
                }
                Err(e) => {
                    prep_err = Some(format!("APK validation failed: {e}"));
                    break;
                }
            }
            local_paths.push(path);
        }

        if let Some(err) = prep_err {
            failed += 1;
            items.push(AppApplyItem {
                package_id: pkg.clone(),
                name: app.name.clone(),
                status: "failed".into(),
                detail: Some(err),
            });
            continue;
        }

        let mut cmd = adb_cmd(serial);
        cmd.arg("install-multiple")
            .arg("--user")
            .arg(user_id.to_string())
            .arg("-r");
        for p in &local_paths {
            cmd.arg(p);
        }
        let out = cmd.output()?;
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .trim()
        .to_string();
        if out.status.success() && combined.contains("Success") {
            installed += 1;
            items.push(AppApplyItem {
                package_id: pkg.clone(),
                name: app.name.clone(),
                status: "installed".into(),
                detail: Some(format!("{} artifact(s)", local_paths.len())),
            });
        } else {
            failed += 1;
            items.push(AppApplyItem {
                package_id: pkg.clone(),
                name: app.name.clone(),
                status: "failed".into(),
                detail: Some(combined),
            });
        }
    }

    let report = AppApplyReport {
        schema: "onix-android-apps-apply-v1".into(),
        user_id,
        dry_run: args.dry_run,
        installed,
        skipped_identical,
        would_install,
        play_store_missing,
        failed,
        items,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Apps apply (user {}, dry_run={}): installed={}, skipped_identical={}, would_install={}, play_store_missing={}, failed={}",
            report.user_id,
            report.dry_run,
            report.installed,
            report.skipped_identical,
            report.would_install,
            report.play_store_missing,
            report.failed
        );
        for item in &report.items {
            if item.status != "skipped_identical" {
                println!(
                    "  [{:18}] {} ({}): {}",
                    item.status,
                    item.name,
                    item.package_id,
                    item.detail.as_deref().unwrap_or("")
                );
            }
        }
    }

    if failed > 0 {
        bail!("{failed} app installation(s) failed");
    }
    Ok(())
}

pub fn run(args: Args) -> Result<()> {
    match args.command {
        AppsCommand::Snapshot(a) => run_snapshot(a),
        AppsCommand::Lock(a) => run_lock(a),
        AppsCommand::Apply(a) => run_apply(a),
    }
}
