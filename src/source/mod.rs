// SPDX-License-Identifier: GPL-3.0-or-later
//! Source adapters for reading iPhone state (live USB via `idevice` or local backup via `crabapple`).

pub mod ios_backup;
pub mod ios_usb;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosDeviceInfo {
    pub udid_hash: String,
    pub device_name: Option<String>,
    pub product_type: Option<String>,
    pub product_version: Option<String>,
    pub build_version: Option<String>,
    pub backup_encrypted: Option<bool>,
    pub free_bytes: Option<u64>,
    pub user_app_count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcePreflightReport {
    pub driver: String,
    pub ready: bool,
    pub devices: Vec<IosDeviceInfo>,
    pub warnings: Vec<String>,
    pub blockers: Vec<String>,
}
