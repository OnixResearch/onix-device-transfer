// SPDX-License-Identifier: GPL-3.0-or-later
//! Durable, bounded, capability-rooted operation ledger compatible with OnixOS conventions.
//!
//! Layout under `<operation-root>/<operation-id>/`:
//!   - `request.json`  (`onix-operation-request-v1`)
//!   - `events/00000000000000000000.json`, ... (`onix-operation-event-v1`)
//!   - `result.json`   (`onix-transfer-operation-result-v1`)
//!   - `terminal.json` (`onix-operation-terminal-v1`)
//!
//! Strict redaction: passphrases, phone numbers, contact PII, message bodies,
//! and file contents MUST NEVER appear in ledger records.

use anyhow::{Context, Result, bail};
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const REQUEST_DOMAIN: &[u8] = b"onix/operation/request/v1\0";
const INSTANCE_DOMAIN: &[u8] = b"onix/operation/instance/v1\0";
const MAX_SUMMARY_BYTES: usize = 512;
const MAX_EVENTS: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationRequestRecord {
    pub schema: String,
    pub producer: String,
    pub operation_kind: String,
    pub request_digest: String,
    pub operation_id: String,
    pub target_machine: String,
    pub target_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_digest: Option<String>,
    pub normalized_args: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationEventRecord {
    pub schema: String,
    pub operation_id: String,
    pub sequence: u64,
    pub stage: String,
    pub summary: String,
    pub timestamp_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationTerminalRecord {
    pub schema: String,
    pub operation_id: String,
    pub outcome: String,
    pub event_count: u64,
    pub timestamp_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferOperationResult {
    pub schema: String,
    pub operation_id: String,
    pub request_digest: String,
    pub bundle_digest: String,
    pub target_machine: String,
    pub target_kind: String,
    pub files_pushed: usize,
    pub files_skipped_identical: usize,
    pub files_verified: usize,
    pub files_mismatched: usize,
    pub dry_run: bool,
    pub verified: bool,
}

pub fn default_operation_root() -> PathBuf {
    if let Ok(env_root) = std::env::var("ONIX_OPERATION_ROOT") {
        if !env_root.trim().is_empty() {
            return PathBuf::from(env_root);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("onix").join("operations");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("onix")
                .join("operations");
        }
    }
    PathBuf::from(".onix-transfer-operations")
}

pub fn compute_request_digest(
    operation_kind: &str,
    target_machine: &str,
    target_kind: &str,
    bundle_digest: Option<&str>,
    normalized_args: &BTreeMap<String, String>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REQUEST_DOMAIN);
    hasher.update(operation_kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_machine.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_kind.as_bytes());
    hasher.update(b"\0");
    if let Some(bd) = bundle_digest {
        hasher.update(bd.as_bytes());
    }
    hasher.update(b"\0");
    for (k, v) in normalized_args {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\0");
    }
    format!("onix-request-blake3:{}", hasher.finalize().to_hex())
}

pub fn compute_operation_id(request_digest: &str, nonce: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INSTANCE_DOMAIN);
    hasher.update(request_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(nonce.as_bytes());
    format!("onix-operation-blake3:{}", hasher.finalize().to_hex())
}

pub struct OperationLedgerWriter {
    operation_id: String,
    request_digest: String,
    op_dir_path: PathBuf,
    op_dir: Dir,
    next_seq: u64,
    closed: bool,
}

impl OperationLedgerWriter {
    pub fn open(
        root: &Path,
        operation_kind: &str,
        target_machine: &str,
        target_kind: &str,
        bundle_digest: Option<&str>,
        normalized_args: BTreeMap<String, String>,
    ) -> Result<Self> {
        if let Ok(meta) = fs::symlink_metadata(root) {
            if meta.file_type().is_symlink() {
                bail!(
                    "operation root must not be a symlink: {}",
                    root.display()
                );
            }
        }
        fs::create_dir_all(root)
            .with_context(|| format!("failed to create operation root {}", root.display()))?;
        let root_dir = Dir::open_ambient_dir(root, ambient_authority())
            .with_context(|| format!("failed to open operation root {}", root.display()))?;

        let request_digest = compute_request_digest(
            operation_kind,
            target_machine,
            target_kind,
            bundle_digest,
            &normalized_args,
        );
        let nonce = format!(
            "{}-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0),
            std::process::id()
        );
        let operation_id = compute_operation_id(&request_digest, &nonce);

        root_dir.create_dir_all(&operation_id)?;
        let op_dir = root_dir.open_dir(&operation_id)?;
        op_dir.create_dir_all("events")?;

        let req = OperationRequestRecord {
            schema: "onix-operation-request-v1".to_string(),
            producer: "onix-transfer".to_string(),
            operation_kind: operation_kind.to_string(),
            request_digest: request_digest.clone(),
            operation_id: operation_id.clone(),
            target_machine: target_machine.to_string(),
            target_kind: target_kind.to_string(),
            bundle_digest: bundle_digest.map(|s| s.to_string()),
            normalized_args,
        };
        write_atomic_json(&op_dir, "request.json", &req)?;

        Ok(Self {
            operation_id: operation_id.clone(),
            request_digest,
            op_dir_path: root.join(operation_id),
            op_dir,
            next_seq: 0,
            closed: false,
        })
    }

    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }

    pub fn dir_path(&self) -> &Path {
        &self.op_dir_path
    }

    pub fn record_event(&mut self, stage: &str, summary: &str) -> Result<()> {
        if self.closed {
            bail!("cannot append event after terminal record");
        }
        if self.next_seq as usize >= MAX_EVENTS {
            bail!("operation event bound ({MAX_EVENTS}) exceeded");
        }
        let mut bounded = summary.to_string();
        if bounded.len() > MAX_SUMMARY_BYTES {
            bounded.truncate(MAX_SUMMARY_BYTES);
        }
        let ev = OperationEventRecord {
            schema: "onix-operation-event-v1".to_string(),
            operation_id: self.operation_id.clone(),
            sequence: self.next_seq,
            stage: stage.to_string(),
            summary: bounded,
            timestamp_utc: Utc::now().to_rfc3339(),
        };
        let rel = format!("events/{:020}.json", self.next_seq);
        write_atomic_json(&self.op_dir, &rel, &ev)?;
        self.next_seq += 1;
        Ok(())
    }

    pub fn finish_with_result(
        mut self,
        result: &TransferOperationResult,
        outcome: &str,
    ) -> Result<PathBuf> {
        if self.closed {
            bail!("operation ledger already terminated");
        }
        write_atomic_json(&self.op_dir, "result.json", result)?;
        let terminal = OperationTerminalRecord {
            schema: "onix-operation-terminal-v1".to_string(),
            operation_id: self.operation_id.clone(),
            outcome: outcome.to_string(),
            event_count: self.next_seq,
            timestamp_utc: Utc::now().to_rfc3339(),
        };
        write_atomic_json(&self.op_dir, "terminal.json", &terminal)?;
        self.closed = true;
        Ok(self.op_dir_path)
    }
}

fn write_atomic_json<T: Serialize>(dir: &Dir, rel_path: &str, value: &T) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    let tmp = format!("{rel_path}.tmp");
    {
        let mut file = dir
            .create(&tmp)
            .with_context(|| format!("failed to create {tmp}"))?;
        file.write_all(&bytes)?;
        file.sync_all().ok();
    }
    dir.rename(&tmp, dir, rel_path)
        .with_context(|| format!("failed to publish {rel_path}"))?;
    Ok(())
}
