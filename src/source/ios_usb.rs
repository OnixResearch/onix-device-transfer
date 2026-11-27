// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust iPhone USB transport powered by `idevice` (`usbmuxd`, `lockdownd`,
//! `mobilebackup2`, `installation_proxy`, `afc`), with optional `idevicebackup2` CLI fallback.

use crate::bundle::hash_identifier;
use crate::source::{IosDeviceInfo, SourcePreflightReport};
use anyhow::{Context, Result, bail};
use idevice::IdeviceService;
use idevice::provider::IdeviceProvider;
use idevice::services::afc::AfcClient;
use idevice::services::installation_proxy::InstallationProxyClient;
use idevice::services::lockdown::LockdownClient;
use idevice::services::mobilebackup2::{FsBackupDelegate, MobileBackup2Client};
use idevice::usbmuxd::{UsbmuxdAddr, UsbmuxdConnection};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupPullDriver {
    IdeviceRust,
    LibimobiledeviceCli,
}

/// Inspect attached iOS devices over `usbmuxd` (read-only preflight).
pub async fn preflight_usb(
    pinned_udid: Option<&str>,
    require_encrypted: bool,
) -> SourcePreflightReport {
    let mut warnings = Vec::new();
    let mut blockers = Vec::new();
    let mut devices = Vec::new();

    let mut mux = match UsbmuxdConnection::default().await {
        Ok(m) => m,
        Err(err) => {
            blockers.push(format!(
                "usbmuxd unavailable ({err}); ensure `usbmuxd` or `netmuxd` is running"
            ));
            return SourcePreflightReport {
                driver: "idevice_usbmuxd".to_string(),
                ready: false,
                devices,
                warnings,
                blockers,
            };
        }
    };

    let mux_devices = match mux.get_devices().await {
        Ok(list) => list,
        Err(err) => {
            blockers.push(format!("failed to enumerate USB iOS devices: {err}"));
            return SourcePreflightReport {
                driver: "idevice_usbmuxd".to_string(),
                ready: false,
                devices,
                warnings,
                blockers,
            };
        }
    };

    let addr = UsbmuxdAddr::from_env_var().unwrap_or_default();
    let filtered: Vec<_> = mux_devices
        .into_iter()
        .filter(|d| pinned_udid.is_none_or(|u| d.udid == u))
        .collect();

    if filtered.is_empty() {
        blockers.push(match pinned_udid {
            Some(u) => format!("pinned iOS device `{u}` not attached over USB"),
            None => "no iOS device attached over USB (unlock phone and tap Trust This Computer)"
                .to_string(),
        });
        return SourcePreflightReport {
            driver: "idevice_usbmuxd".to_string(),
            ready: false,
            devices,
            warnings,
            blockers,
        };
    }

    if filtered.len() > 1 && pinned_udid.is_none() {
        warnings.push(format!(
            "multiple iOS devices attached ({}); pass --udid to select deterministically",
            filtered.len()
        ));
    }

    for dev in filtered {
        let provider = dev.to_provider(addr.clone(), "onix-transfer");
        let udid_hash = hash_identifier("onix/ios-udid/v1", &dev.udid);

        let mut info = IosDeviceInfo {
            udid_hash,
            device_name: None,
            product_type: None,
            product_version: None,
            build_version: None,
            backup_encrypted: None,
            free_bytes: None,
            user_app_count: None,
        };

        match LockdownClient::connect(&provider).await {
            Ok(mut lockdown) => {
                if let Ok(pairing) = provider.get_pairing_file().await {
                    let _ = lockdown.start_session(&pairing).await;
                }
                info.device_name = lockdown
                    .get_value(Some("DeviceName"), None)
                    .await
                    .ok()
                    .and_then(|v| v.as_string().map(|s| s.to_string()));
                info.product_type = lockdown
                    .get_value(Some("ProductType"), None)
                    .await
                    .ok()
                    .and_then(|v| v.as_string().map(|s| s.to_string()));
                info.product_version = lockdown
                    .get_value(Some("ProductVersion"), None)
                    .await
                    .ok()
                    .and_then(|v| v.as_string().map(|s| s.to_string()));
                info.build_version = lockdown
                    .get_value(Some("BuildVersion"), None)
                    .await
                    .ok()
                    .and_then(|v| v.as_string().map(|s| s.to_string()));
            }
            Err(err) => {
                blockers.push(format!(
                    "failed to connect to lockdownd (ensure device is unlocked & trusted): {err}"
                ));
            }
        }

        match MobileBackup2Client::connect(&provider).await {
            Ok(mut mb2) => {
                info.backup_encrypted = mb2.check_backup_encryption().await.ok();
                info.free_bytes = mb2.get_freespace().await.ok();
                let _ = mb2.disconnect().await;
            }
            Err(err) => {
                warnings.push(format!("mobilebackup2 probe skipped: {err}"));
            }
        }

        if let Ok(mut inst) = InstallationProxyClient::connect(&provider).await {
            if let Ok(apps) = inst.get_apps(Some("User"), None).await {
                info.user_app_count = Some(apps.len());
            }
        }

        if require_encrypted && info.backup_encrypted == Some(false) {
            blockers.push(
                "iOS backup encryption is disabled; enable encrypted backups so Messages and Call History are included (or set require_encrypted = false)"
                    .to_string(),
            );
        }

        warnings.push(
            "Verify iCloud Photos 'Download and Keep Originals' is enabled on the iPhone so DCIM is complete."
                .to_string(),
        );
        devices.push(info);
    }

    let ready = blockers.is_empty() && !devices.is_empty();
    SourcePreflightReport {
        driver: "idevice_usbmuxd".to_string(),
        ready,
        devices,
        warnings,
        blockers,
    }
}

/// Pull a fresh local iOS backup over USB into `backup_root/<udid>` using either pure-Rust
/// `idevice` (`MobileBackup2Client`) or `idevicebackup2` CLI fallback.
pub async fn pull_backup_over_usb(
    backup_root: &Path,
    pinned_udid: Option<&str>,
    driver: BackupPullDriver,
) -> Result<(PathBuf, BTreeMap<String, String>)> {
    std::fs::create_dir_all(backup_root)
        .with_context(|| format!("failed to create backup root {}", backup_root.display()))?;

    let mut mux = UsbmuxdConnection::default()
        .await
        .context("failed to connect to usbmuxd")?;
    let devices = mux
        .get_devices()
        .await
        .context("failed to list USB iOS devices")?;
    let dev = match pinned_udid {
        Some(u) => devices
            .into_iter()
            .find(|d| d.udid == u)
            .ok_or_else(|| anyhow::anyhow!("iOS device `{u}` not found on usbmuxd"))?,
        None => {
            if devices.len() != 1 {
                bail!(
                    "expected exactly 1 USB iOS device, found {} (pass --udid to disambiguate)",
                    devices.len()
                );
            }
            devices.into_iter().next().unwrap()
        }
    };

    let addr = UsbmuxdAddr::from_env_var().unwrap_or_default();
    let provider = dev.to_provider(addr, "onix-transfer");

    // Collect live user app versions from installation_proxy before/alongside backup.
    let mut live_apps = BTreeMap::new();
    if let Ok(mut inst) = InstallationProxyClient::connect(&provider).await {
        if let Ok(apps) = inst.get_apps(Some("User"), None).await {
            for (bundle_id, val) in apps {
                let ver = val
                    .as_dictionary()
                    .and_then(|d| {
                        d.get("CFBundleShortVersionString")
                            .or_else(|| d.get("CFBundleVersion"))
                    })
                    .and_then(|v| v.as_string())
                    .unwrap_or("")
                    .to_string();
                live_apps.insert(bundle_id, ver);
            }
        }
    }

    match driver {
        BackupPullDriver::IdeviceRust => {
            let mut mb2 = MobileBackup2Client::connect(&provider)
                .await
                .context("failed to connect to mobilebackup2 via idevice")?;
            let mut opts = plist::Dictionary::new();
            opts.insert("ForceFullBackup".to_string(), plist::Value::Boolean(true));
            let delegate = FsBackupDelegate;
            let response = mb2
                .backup_from_path(backup_root, Some(&dev.udid), Some(opts), &delegate)
                .await
                .context("idevice mobilebackup2 backup failed")?;
            let _ = mb2.disconnect().await;
            if let Some(dict) = response {
                if let Some(code) = dict.get("ErrorCode").and_then(|v| v.as_signed_integer()) {
                    if code != 0 {
                        let desc = dict
                            .get("ErrorDescription")
                            .and_then(|v| v.as_string())
                            .unwrap_or("unknown mobilebackup2 error");
                        bail!("mobilebackup2 returned error code {code}: {desc}");
                    }
                }
            }
        }
        BackupPullDriver::LibimobiledeviceCli => {
            let status = Command::new("idevicebackup2")
                .arg("-u")
                .arg(&dev.udid)
                .arg("backup")
                .arg("--full")
                .arg(backup_root)
                .status()
                .context("failed to spawn `idevicebackup2` CLI fallback")?;
            if !status.success() {
                bail!("`idevicebackup2 backup --full` exited with status {status}");
            }
        }
    }

    Ok((backup_root.join(&dev.udid), live_apps))
}

/// Optional direct AFC media listing for diagnostics or supplementing DCIM.
pub async fn list_afc_dcim_entries(pinned_udid: Option<&str>) -> Result<Vec<String>> {
    let mut mux = UsbmuxdConnection::default()
        .await
        .context("failed to connect to usbmuxd")?;
    let devices = mux.get_devices().await?;
    let dev = match pinned_udid {
        Some(u) => devices
            .into_iter()
            .find(|d| d.udid == u)
            .ok_or_else(|| anyhow::anyhow!("iOS device `{u}` not found"))?,
        None => devices
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("no iOS device connected"))?,
    };
    let addr = UsbmuxdAddr::from_env_var().unwrap_or_default();
    let provider = dev.to_provider(addr, "onix-transfer");
    let mut afc = AfcClient::connect(&provider)
        .await
        .context("failed to connect to AFC service")?;

    let mut out = Vec::new();
    let mut stack = vec!["/DCIM".to_string()];
    while let Some(dir) = stack.pop() {
        let mut entries = match afc.list_dir(&dir).await {
            Ok(e) => e,
            Err(_) => continue,
        };
        entries.sort();
        for name in entries {
            if name == "." || name == ".." {
                continue;
            }
            let full = format!("{dir}/{name}");
            if let Ok(info) = afc.get_file_info(&full).await {
                if info.st_ifmt == "S_IFDIR" {
                    stack.push(full);
                } else {
                    out.push(full);
                }
            }
        }
    }
    out.sort();
    Ok(out)
}
