// SPDX-License-Identifier: GPL-3.0-or-later
//! Canonical, content-addressed Portable Personal State Bundle (`onix-transfer-bundle-v1`).
//!
//! Every file written into a bundle is validated against capability-safe relative paths
//! (no absolute paths, no `..`, no NUL bytes), hashed with both BLAKE3 (canonical Onix
//! identity) and SHA-256 (for fast on-device verification with Android toybox `sha256sum`),
//! and recorded in a deterministically sorted `manifest.json`.

use anyhow::{Context, Result, bail};
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

pub const BUNDLE_SCHEMA_V1: &str = "onix-transfer-bundle-v1";
pub const BUNDLE_DIGEST_DOMAIN: &[u8] = b"onix/device-transfer/bundle/v1\0";

pub const REQUIRED_NON_CLAIMS: &[&str] = &[
    "icloud_uncached_originals_not_fetched",
    "apple_keychain_and_passkeys_not_extracted",
    "esim_and_carrier_profiles_not_transferred",
    "third_party_encrypted_app_sandboxes_not_migrated",
    "drm_protected_media_not_decrypted",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileCategory {
    Media,
    VoiceMemos,
    Contacts,
    Calendars,
    Messages,
    MessageAttachments,
    Calls,
    Apps,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceDeviceSummary {
    pub driver: String,
    pub udid_hash: String,
    pub product_type: Option<String>,
    pub product_version: Option<String>,
    pub build_version: Option<String>,
    pub encrypted_backup: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleFileRecord {
    pub category: FileCategory,
    /// Relative path inside the bundle directory (POSIX `/`-separated, sorted key).
    pub bundle_path: String,
    /// Relative destination path within the category root on the target device.
    pub logical_path: String,
    /// Original iOS backup domain, if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_domain: Option<String>,
    pub size_bytes: u64,
    pub blake3: String,
    pub sha256: String,
    /// Original Unix mtime in seconds if known (used to preserve photo/media timestamps).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtime_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TransferCounts {
    pub media_files: usize,
    pub voice_memo_files: usize,
    pub contacts: usize,
    pub calendar_events: usize,
    pub messages: usize,
    pub message_attachments: usize,
    pub call_records: usize,
    pub ios_apps: usize,
    pub mapped_android_apps: usize,
    pub mapped_nixos_apps: usize,
    pub unmapped_apps: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    pub schema: String,
    pub bundle_digest: String,
    pub source: SourceDeviceSummary,
    pub counts: TransferCounts,
    pub files: Vec<BundleFileRecord>,
    pub warnings: Vec<String>,
    pub non_claims: Vec<String>,
}

/// Validates and normalizes a relative POSIX path with no traversal or leading slash.
pub fn sanitize_relative_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("relative path must not be empty");
    }
    if raw.contains('\0') {
        bail!("relative path must not contain NUL bytes");
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        bail!("relative path must not be absolute: {raw}");
    }
    let mut parts = Vec::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path segment in {raw}"))?;
                if s.is_empty() || s == "." || s == ".." {
                    bail!("invalid path segment in {raw}");
                }
                parts.push(s.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("forbidden path traversal or root component in {raw}");
            }
        }
    }
    if parts.is_empty() {
        bail!("relative path resolved to empty: {raw}");
    }
    Ok(parts.join("/"))
}

/// Hash raw bytes with BLAKE3 and SHA-256 in one pass over the slice.
pub fn hash_bytes(bytes: &[u8]) -> (String, String) {
    let b3 = blake3::hash(bytes).to_hex().to_string();
    let mut sha = Sha256::new();
    sha.update(bytes);
    let sha_hex = hex::encode(sha.finalize());
    (b3, sha_hex)
}

/// Deterministic privacy-preserving hash for device identifiers in manifests/ledgers.
pub fn hash_identifier(domain: &str, value: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(value.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Compute the canonical BLAKE3 bundle digest over sorted file records and counts.
/// Independent of filesystem timestamps or wall-clock time.
pub fn compute_bundle_digest(
    source: &SourceDeviceSummary,
    counts: &TransferCounts,
    sorted_files: &[BundleFileRecord],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BUNDLE_DIGEST_DOMAIN);
    hasher.update(source.driver.as_bytes());
    hasher.update(b"\0");
    hasher.update(source.udid_hash.as_bytes());
    hasher.update(b"\0");
    hasher.update(if source.encrypted_backup { b"1" } else { b"0" });
    hasher.update(b"\0");
    if let Ok(counts_json) = serde_json::to_vec(counts) {
        hasher.update(&counts_json);
    }
    hasher.update(b"\0");
    for f in sorted_files {
        hasher.update(f.bundle_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(f.logical_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(f.blake3.as_bytes());
        hasher.update(b"\0");
        hasher.update(&f.size_bytes.to_le_bytes());
        hasher.update(b"\0");
    }
    format!("onix-bundle-blake3:{}", hasher.finalize().to_hex())
}

/// Capability-rooted writer for assembling an immutable `onix-transfer-bundle-v1` directory.
pub struct BundleWriter {
    root_path: PathBuf,
    cap_dir: Dir,
    records: BTreeMap<String, BundleFileRecord>,
}

impl BundleWriter {
    pub fn create(root_path: &Path) -> Result<Self> {
        fs::create_dir_all(root_path)
            .with_context(|| format!("failed to create bundle directory {}", root_path.display()))?;
        let cap_dir = Dir::open_ambient_dir(root_path, ambient_authority())
            .with_context(|| format!("failed to open capability dir {}", root_path.display()))?;
        Ok(Self {
            root_path: root_path.to_path_buf(),
            cap_dir,
            records: BTreeMap::new(),
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub fn write_file(
        &mut self,
        category: FileCategory,
        bundle_path: &str,
        logical_path: &str,
        source_domain: Option<String>,
        bytes: &[u8],
        mtime_unix: Option<i64>,
    ) -> Result<BundleFileRecord> {
        let mut cursor = std::io::Cursor::new(bytes);
        self.write_reader(
            category,
            bundle_path,
            logical_path,
            source_domain,
            &mut cursor,
            mtime_unix,
        )
    }

    /// Stream arbitrary-sized payloads (e.g. multi-GB 4K videos) into the bundle with
    /// constant memory while computing BLAKE3 and SHA-256 in a single pass.
    pub fn write_reader<R: std::io::Read>(
        &mut self,
        category: FileCategory,
        bundle_path: &str,
        logical_path: &str,
        source_domain: Option<String>,
        reader: &mut R,
        mtime_unix: Option<i64>,
    ) -> Result<BundleFileRecord> {
        let safe_bundle_path = sanitize_relative_path(bundle_path)?;
        let safe_logical_path = sanitize_relative_path(logical_path)?;

        if let Some(parent) = Path::new(&safe_bundle_path).parent() {
            if !parent.as_os_str().is_empty() {
                self.cap_dir.create_dir_all(parent).with_context(|| {
                    format!("failed to create parent directory {}", parent.display())
                })?;
            }
        }

        let mut file = self
            .cap_dir
            .create(&safe_bundle_path)
            .with_context(|| format!("failed to create bundle file {safe_bundle_path}"))?;

        let mut b3_hasher = blake3::Hasher::new();
        let mut sha_hasher = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut total_bytes = 0u64;

        loop {
            let n = reader
                .read(&mut buf)
                .with_context(|| format!("failed reading stream for {safe_bundle_path}"))?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            file.write_all(chunk)
                .with_context(|| format!("failed to write bundle file {safe_bundle_path}"))?;
            b3_hasher.update(chunk);
            sha_hasher.update(chunk);
            total_bytes += n as u64;
        }
        file.sync_all().ok();

        let blake3 = b3_hasher.finalize().to_hex().to_string();
        let sha256 = hex::encode(sha_hasher.finalize());
        let record = BundleFileRecord {
            category,
            bundle_path: safe_bundle_path.clone(),
            logical_path: safe_logical_path,
            source_domain,
            size_bytes: total_bytes,
            blake3,
            sha256,
            mtime_unix,
        };
        self.records.insert(safe_bundle_path, record.clone());
        Ok(record)
    }

    pub fn finalize(
        self,
        source: SourceDeviceSummary,
        counts: TransferCounts,
        mut warnings: Vec<String>,
        non_claims: Vec<String>,
    ) -> Result<BundleManifest> {
        warnings.sort();
        warnings.dedup();
        let files: Vec<BundleFileRecord> = self.records.into_values().collect();
        let bundle_digest = compute_bundle_digest(&source, &counts, &files);
        let manifest = BundleManifest {
            schema: BUNDLE_SCHEMA_V1.to_string(),
            bundle_digest,
            source,
            counts,
            files,
            warnings,
            non_claims,
        };

        let mut json = serde_json::to_vec_pretty(&manifest)?;
        json.push(b'\n');
        let tmp_name = "manifest.json.tmp";
        {
            let mut tmp = self
                .cap_dir
                .create(tmp_name)
                .context("failed to create manifest.json.tmp")?;
            tmp.write_all(&json)?;
            tmp.sync_all().ok();
        }
        self.cap_dir
            .rename(tmp_name, &self.cap_dir, "manifest.json")
            .with_context(|| {
                format!(
                    "failed to atomically publish manifest.json in {}",
                    self.root_path.display()
                )
            })?;
        Ok(manifest)
    }
}

/// Load and validate only a standalone `manifest.json` file (verifying schema and
/// canonical `bundle_digest` without requiring the local bundle directory on disk).
pub fn load_manifest_only(manifest_path: &Path) -> Result<BundleManifest> {
    let raw = fs::read(manifest_path)
        .with_context(|| format!("failed to read manifest file {}", manifest_path.display()))?;
    let manifest: BundleManifest = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse manifest JSON {}", manifest_path.display()))?;
    if manifest.schema != BUNDLE_SCHEMA_V1 {
        bail!(
            "unsupported bundle schema `{}` (expected `{BUNDLE_SCHEMA_V1}`)",
            manifest.schema
        );
    }
    let expected_digest =
        compute_bundle_digest(&manifest.source, &manifest.counts, &manifest.files);
    if expected_digest != manifest.bundle_digest {
        bail!(
            "bundle_digest mismatch: manifest={} computed={expected_digest}",
            manifest.bundle_digest
        );
    }
    Ok(manifest)
}

/// Load and validate `manifest.json` and file sizes/existence without re-hashing every byte.
/// Useful for large (100+ GiB) bundles that were just extracted and will be SHA-256 verified on target.
pub fn load_bundle_manifest_fast(bundle_dir: &Path) -> Result<BundleManifest> {
    let cap_dir = Dir::open_ambient_dir(bundle_dir, ambient_authority())
        .with_context(|| format!("failed to open bundle directory {}", bundle_dir.display()))?;
    let raw = cap_dir
        .read("manifest.json")
        .with_context(|| format!("missing manifest.json in {}", bundle_dir.display()))?;
    let manifest: BundleManifest =
        serde_json::from_slice(&raw).context("failed to parse bundle manifest.json")?;
    if manifest.schema != BUNDLE_SCHEMA_V1 {
        bail!(
            "unsupported bundle schema `{}` (expected `{BUNDLE_SCHEMA_V1}`)",
            manifest.schema
        );
    }

    for entry in &manifest.files {
        let safe_path = sanitize_relative_path(&entry.bundle_path)?;
        let meta = cap_dir
            .symlink_metadata(&safe_path)
            .with_context(|| format!("bundle file missing: {safe_path}"))?;
        if meta.file_type().is_symlink() {
            bail!("bundle contains forbidden symlink: {safe_path}");
        }
        if meta.len() != entry.size_bytes {
            bail!(
                "size mismatch for {safe_path}: manifest={} actual={}",
                entry.size_bytes,
                meta.len()
            );
        }
    }

    let expected_digest =
        compute_bundle_digest(&manifest.source, &manifest.counts, &manifest.files);
    if expected_digest != manifest.bundle_digest {
        bail!(
            "bundle_digest mismatch: manifest={} computed={expected_digest}",
            manifest.bundle_digest
        );
    }
    Ok(manifest)
}

/// Load and strictly validate an existing `onix-transfer-bundle-v1` manifest and its file hashes.
pub fn load_and_verify_bundle(bundle_dir: &Path) -> Result<BundleManifest> {
    let cap_dir = Dir::open_ambient_dir(bundle_dir, ambient_authority())
        .with_context(|| format!("failed to open bundle directory {}", bundle_dir.display()))?;
    let raw = cap_dir
        .read("manifest.json")
        .with_context(|| format!("missing manifest.json in {}", bundle_dir.display()))?;
    let manifest: BundleManifest =
        serde_json::from_slice(&raw).context("failed to parse bundle manifest.json")?;
    if manifest.schema != BUNDLE_SCHEMA_V1 {
        bail!(
            "unsupported bundle schema `{}` (expected `{BUNDLE_SCHEMA_V1}`)",
            manifest.schema
        );
    }

    // Verify every file exists inside the capability root and matches both digests.
    for entry in &manifest.files {
        let safe_path = sanitize_relative_path(&entry.bundle_path)?;
        let meta = cap_dir
            .symlink_metadata(&safe_path)
            .with_context(|| format!("bundle file missing: {safe_path}"))?;
        if meta.file_type().is_symlink() {
            bail!("bundle contains forbidden symlink: {safe_path}");
        }
        let mut file = cap_dir
            .open(&safe_path)
            .with_context(|| format!("failed to open bundle file {safe_path}"))?;
        let mut b3_hasher = blake3::Hasher::new();
        let mut sha_hasher = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut actual_size = 0u64;
        loop {
            let n = std::io::Read::read(&mut file, &mut buf)
                .with_context(|| format!("failed to read bundle file {safe_path}"))?;
            if n == 0 {
                break;
            }
            b3_hasher.update(&buf[..n]);
            sha_hasher.update(&buf[..n]);
            actual_size += n as u64;
        }
        if actual_size != entry.size_bytes {
            bail!(
                "size mismatch for {safe_path}: manifest={} actual={actual_size}",
                entry.size_bytes,
            );
        }
        let b3 = b3_hasher.finalize().to_hex().to_string();
        let sha = hex::encode(sha_hasher.finalize());
        if b3 != entry.blake3 || sha != entry.sha256 {
            bail!("digest mismatch for bundle file {safe_path}");
        }
    }

    let expected_digest =
        compute_bundle_digest(&manifest.source, &manifest.counts, &manifest.files);
    if expected_digest != manifest.bundle_digest {
        bail!(
            "bundle_digest mismatch: manifest={} computed={expected_digest}",
            manifest.bundle_digest
        );
    }
    Ok(manifest)
}
