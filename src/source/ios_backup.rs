// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic iOS backup reader and normalizer powered by `crabapple` and `imessage-database`.
//!
//! Reads an encrypted or unencrypted local iOS backup (`Manifest.plist` + `Manifest.db`)
//! and produces a strictly sorted, content-addressed `onix-transfer-bundle-v1`:
//!   - Media (`media/...`) & Voice Memos (`voice_memos/...`) lossless originals
//!   - Contacts (`contacts/contacts.vcf` vCard 4.0 + `contacts/contacts.json`)
//!   - Calendars (`calendars/calendars.ics` RFC 5545 iCalendar 2.0)
//!   - Messages (`messages/messages.ndjson` `sms-ie` NDJSON + `messages/attachments/...`)
//!   - Call history (`calls/calls.json` `sms-ie` JSON)
//!   - App inventory (`apps/ios_apps.json`, `apps/obtainium.json`, `apps/android-apps-snippet.ncl`,
//!     `apps/nixos-packages.json`, `apps/unmapped_apps.json`)

use crate::bundle::{
    BundleManifest, BundleWriter, FileCategory, SourceDeviceSummary, TransferCounts, hash_bytes,
    hash_identifier, sanitize_relative_path,
};
use crate::policy::{AppMapping, CategoryMode, TapbackMode, TransferPolicy};
use anyhow::{Context, Result, bail};
use base64::Engine;
use chrono::{DateTime, TimeZone, Utc};
use crabapple::{Authentication, Backup};
use imessage_database::tables::attachment::Attachment;
use imessage_database::tables::capabilities::Capabilities;
use imessage_database::tables::chat::Chat;
use imessage_database::tables::handle::Handle;
use imessage_database::tables::messages::Message;
use imessage_database::util::query_context::QueryContext;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use tempfile::NamedTempFile;

/// Seconds between Unix epoch (1970-01-01) and Apple CoreData epoch (2001-01-01).
const APPLE_COREDATA_EPOCH_OFFSET: i64 = 978_307_200;
/// Inline MMS attachment base64 size cap for `sms-ie` NDJSON (2 MiB); larger attachments stay as sidecar files.
const MAX_INLINE_MMS_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CanonicalContact {
    uid: String,
    display_name: String,
    first_name: String,
    middle_name: String,
    last_name: String,
    organization: String,
    nickname: String,
    note: String,
    phones: Vec<LabeledValue>,
    emails: Vec<LabeledValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct LabeledValue {
    label: String,
    value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CanonicalCalendarEvent {
    uid: String,
    calendar_name: String,
    summary: String,
    description: String,
    location: String,
    start_unix: i64,
    end_unix: i64,
    all_day: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SmsIeCallRecord {
    number: String,
    date: String,
    duration: String,
    #[serde(rename = "type")]
    call_type: String,
    __onix_unique_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IosAppRecord {
    bundle_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    container_class: String,
    mapped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    android_package_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nixos_package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    migration_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ObtainiumExportApp {
    id: String,
    url: String,
    author: String,
    name: String,
    #[serde(rename = "additionalSettings")]
    additional_settings: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ObtainiumExport {
    apps: Vec<ObtainiumExportApp>,
}

/// Extract and deterministically normalize a local iOS backup into `out_bundle_dir`.
pub fn extract_ios_backup_to_bundle(
    backup_dir: &Path,
    auth: &Authentication,
    policy: &TransferPolicy,
    driver_label: &str,
    live_apps: &BTreeMap<String, String>,
    out_bundle_dir: &Path,
) -> Result<BundleManifest> {
    let backup = Backup::open(backup_dir, auth)
        .with_context(|| format!("failed to open iOS backup at {}", backup_dir.display()))?;

    if policy.source.require_encrypted && !backup.is_encrypted() {
        bail!(
            "backup at {} is unencrypted, but policy requires require_encrypted = true (pass --allow-unencrypted or update policy)",
            backup_dir.display()
        );
    }

    let lockdown = backup.lockdown();
    let udid_raw = if !lockdown.unique_device_id.is_empty() {
        lockdown.unique_device_id.as_str()
    } else {
        backup.udid().unwrap_or("unknown")
    };

    let source_summary = SourceDeviceSummary {
        driver: driver_label.to_string(),
        udid_hash: hash_identifier("onix/ios-udid/v1", udid_raw),
        product_type: non_empty(&lockdown.product_type),
        product_version: non_empty(&lockdown.product_version),
        build_version: non_empty(&lockdown.build_version),
        encrypted_backup: backup.is_encrypted(),
    };

    let mut warnings = Vec::new();
    let manifest_rows = query_target_manifest_rows(&backup)
        .context("failed to query target domains from iOS backup Manifest.db")?;

    // Lookup map from `(domain, relativePath)` -> `fileID` for databases and SMS attachments.
    let mut file_id_index: BTreeMap<(String, String), String> = BTreeMap::new();
    for row in &manifest_rows {
        file_id_index.insert(
            (row.domain.clone(), row.relative_path.clone()),
            row.file_id.clone(),
        );
    }

    let mut writer = BundleWriter::create(out_bundle_dir)?;
    let mut counts = TransferCounts::default();

    // 1. Media (DCIM photos & videos) — streamed with constant memory.
    if policy.categories.media.mode == CategoryMode::Lossless {
        for row in &manifest_rows {
            if (row.domain == "CameraRollDomain" || row.domain == "MediaDomain")
                && row.relative_path.starts_with("Media/DCIM/")
            {
                let rel_after = row
                    .relative_path
                    .trim_start_matches("Media/")
                    .trim_start_matches('/');
                let Ok(safe_rel) = sanitize_relative_path(rel_after) else {
                    warnings.push(format!(
                        "skipped unsafe media path: {}/{}",
                        row.domain, row.relative_path
                    ));
                    continue;
                };
                match backup.get_file(&row.file_id) {
                    Ok(entry) => match open_backup_entry_reader(&backup, &entry) {
                        Ok(mut reader) => {
                            let mtime = (entry.metadata.last_modified > 0)
                                .then_some(entry.metadata.last_modified as i64);
                            writer.write_reader(
                                FileCategory::Media,
                                &format!("media/{safe_rel}"),
                                &safe_rel,
                                Some(row.domain.clone()),
                                &mut reader,
                                mtime,
                            )?;
                            counts.media_files += 1;
                        }
                        Err(err) => warnings.push(format!(
                            "failed to stream media {}/{}: {err}",
                            row.domain, row.relative_path
                        )),
                    },
                    Err(err) => warnings.push(format!(
                        "failed to load metadata for media {}/{}: {err}",
                        row.domain, row.relative_path
                    )),
                }
            }
        }
    }

    // 2. Voice Memos — streamed with constant memory.
    if policy.categories.voice_memos.mode == CategoryMode::Lossless {
        for row in &manifest_rows {
            if row.domain == "MediaDomain"
                && row.relative_path.starts_with("Media/Recordings/")
                && is_audio_file(&row.relative_path)
            {
                let rel_after = row
                    .relative_path
                    .trim_start_matches("Media/Recordings/")
                    .trim_start_matches('/');
                let Ok(safe_rel) = sanitize_relative_path(rel_after) else {
                    continue;
                };
                match backup.get_file(&row.file_id) {
                    Ok(entry) => match open_backup_entry_reader(&backup, &entry) {
                        Ok(mut reader) => {
                            let mtime = (entry.metadata.last_modified > 0)
                                .then_some(entry.metadata.last_modified as i64);
                            writer.write_reader(
                                FileCategory::VoiceMemos,
                                &format!("voice_memos/{safe_rel}"),
                                &safe_rel,
                                Some(row.domain.clone()),
                                &mut reader,
                                mtime,
                            )?;
                            counts.voice_memo_files += 1;
                        }
                        Err(err) => warnings.push(format!(
                            "failed to stream voice memo {}: {err}",
                            row.relative_path
                        )),
                    },
                    Err(err) => warnings.push(format!(
                        "failed to load metadata for voice memo {}: {err}",
                        row.relative_path
                    )),
                }
            }
        }
    }

    // 3. Contacts (AddressBook.sqlitedb -> vCard 4.0 + canonical JSON)
    if policy.categories.contacts.mode == CategoryMode::Lossless {
        if let Some(file_id) = file_id_index.get(&(
            "HomeDomain".to_string(),
            "Library/AddressBook/AddressBook.sqlitedb".to_string(),
        )) {
            let entry = backup
                .get_file(file_id)
                .context("failed to load AddressBook.sqlitedb metadata")?;
            let db_bytes = read_backup_entry(&backup, &entry)
                .context("failed to read AddressBook.sqlitedb")?;
            let contacts = parse_ios_contacts(&db_bytes)?;
            counts.contacts = contacts.len();
            let vcf = render_vcards(&contacts);
            writer.write_file(
                FileCategory::Contacts,
                "contacts/contacts.vcf",
                "contacts.vcf",
                Some("HomeDomain".to_string()),
                vcf.as_bytes(),
                None,
            )?;
            let mut json = serde_json::to_vec_pretty(&contacts)?;
            json.push(b'\n');
            writer.write_file(
                FileCategory::Contacts,
                "contacts/contacts.json",
                "contacts.json",
                Some("HomeDomain".to_string()),
                &json,
                None,
            )?;
        } else {
            warnings.push("AddressBook.sqlitedb not found in backup".to_string());
        }
    }

    // 4. Calendars (Calendar.sqlitedb -> RFC 5545 iCalendar 2.0)
    if policy.categories.calendars.mode == CategoryMode::Lossless {
        if let Some(file_id) = file_id_index.get(&(
            "HomeDomain".to_string(),
            "Library/Calendar/Calendar.sqlitedb".to_string(),
        )) {
            let entry = backup
                .get_file(file_id)
                .context("failed to load Calendar.sqlitedb metadata")?;
            let db_bytes = read_backup_entry(&backup, &entry)
                .context("failed to read Calendar.sqlitedb")?;
            let events = parse_ios_calendars(&db_bytes)?;
            counts.calendar_events = events.len();
            let ics = render_icalendar(&events);
            writer.write_file(
                FileCategory::Calendars,
                "calendars/calendars.ics",
                "calendars.ics",
                Some("HomeDomain".to_string()),
                ics.as_bytes(),
                None,
            )?;
        } else {
            warnings.push("Calendar.sqlitedb not found in backup".to_string());
        }
    }

    // 5. Messages (sms.db via `imessage-database` -> `sms-ie` NDJSON + attachments)
    if policy.categories.messages.mode == CategoryMode::Lossless {
        if let Some(file_id) = file_id_index.get(&(
            "HomeDomain".to_string(),
            "Library/SMS/sms.db".to_string(),
        )) {
            let entry = backup
                .get_file(file_id)
                .context("failed to load Library/SMS/sms.db metadata")?;
            let db_bytes = read_backup_entry(&backup, &entry)
                .context("failed to read Library/SMS/sms.db")?;
            let msg_stats = extract_messages_to_sms_ie(
                &db_bytes,
                &backup,
                &file_id_index,
                policy.categories.messages.include_attachments,
                policy.categories.messages.tapback_mode,
                &mut writer,
                &mut warnings,
            )?;
            counts.messages = msg_stats.message_count;
            counts.message_attachments = msg_stats.attachment_count;
        } else {
            warnings.push(
                "Library/SMS/sms.db not found in backup (ensure backup is encrypted if Messages are expected)"
                    .to_string(),
            );
        }
    }

    // 6. Call History (CallHistory.storedata -> `sms-ie` calls.json)
    if policy.categories.calls.mode == CategoryMode::Lossless {
        if let Some(file_id) = file_id_index.get(&(
            "HomeDomain".to_string(),
            "Library/CallHistoryDB/CallHistory.storedata".to_string(),
        )) {
            let entry = backup
                .get_file(file_id)
                .context("failed to load CallHistory.storedata metadata")?;
            let db_bytes = read_backup_entry(&backup, &entry)
                .context("failed to read CallHistory.storedata")?;
            let calls = parse_ios_call_history(&db_bytes)?;
            counts.call_records = calls.len();
            let mut json = serde_json::to_vec_pretty(&calls)?;
            json.push(b'\n');
            writer.write_file(
                FileCategory::Calls,
                "calls/calls.json",
                "calls.json",
                Some("HomeDomain".to_string()),
                &json,
                None,
            )?;
        } else {
            warnings.push("CallHistory.storedata not found in backup".to_string());
        }
    }

    // 7. App Inventory & Obtainium / OnixOS / NixOS projection
    if policy.categories.apps.mode == CategoryMode::Lossless {
        let app_stats = emit_app_inventory(&backup, live_apps, policy, &mut writer)?;
        counts.ios_apps = app_stats.total_ios;
        counts.mapped_android_apps = app_stats.mapped_android;
        counts.mapped_nixos_apps = app_stats.mapped_nixos;
        counts.unmapped_apps = app_stats.unmapped;
    }

    writer.finalize(source_summary, counts, warnings, policy.non_claims.clone())
}

struct ManifestRowKey {
    file_id: String,
    domain: String,
    relative_path: String,
}

fn query_target_manifest_rows(backup: &Backup) -> Result<Vec<ManifestRowKey>> {
    let conn = backup
        .manifest_db
        .db()
        .map_err(|e| anyhow::anyhow!("Manifest.db handle closed: {e}"))?;
    let mut stmt = conn.prepare(
        "SELECT fileID, domain, relativePath FROM Files \
         WHERE flags = 1 AND domain IN ('CameraRollDomain', 'MediaDomain', 'HomeDomain') \
         ORDER BY domain, relativePath, fileID",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(ManifestRowKey {
            file_id: row.get(0)?,
            domain: row.get(1)?,
            relative_path: row.get(2)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn open_backup_entry_reader(
    backup: &Backup,
    entry: &crabapple::backup::models::file::BackupFileEntry,
) -> Result<Box<dyn std::io::Read>> {
    if backup.is_encrypted() && entry.metadata.encryption_key.is_some() {
        let reader = backup
            .decrypt_entry_stream(entry)
            .map_err(|e| anyhow::anyhow!("crabapple decrypt_entry_stream failed: {e}"))?;
        Ok(Box::new(reader))
    } else {
        let src = backup.backup_path.join(entry.source());
        let file = std::fs::File::open(&src)
            .with_context(|| format!("failed to open unencrypted backup blob {}", src.display()))?;
        Ok(Box::new(std::io::BufReader::new(file)))
    }
}

fn read_backup_entry(
    backup: &Backup,
    entry: &crabapple::backup::models::file::BackupFileEntry,
) -> Result<Vec<u8>> {
    if backup.is_encrypted() && entry.metadata.encryption_key.is_some() {
        backup
            .decrypt_entry(entry)
            .map_err(|e| anyhow::anyhow!("crabapple decrypt_entry failed: {e}"))
    } else {
        let src = backup.backup_path.join(entry.source());
        std::fs::read(&src)
            .with_context(|| format!("failed to read unencrypted backup blob {}", src.display()))
    }
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn is_audio_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".m4a")
        || lower.ends_with(".mp3")
        || lower.ends_with(".wav")
        || lower.ends_with(".caf")
        || lower.ends_with(".aac")
        || lower.ends_with(".opus")
}

fn open_temp_sqlite(bytes: &[u8]) -> Result<(NamedTempFile, Connection)> {
    let mut tmp = NamedTempFile::new().context("failed to allocate temp sqlite file")?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    let conn = Connection::open_with_flags(
        tmp.path(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .context("failed to open decrypted SQLite database")?;
    Ok((tmp, conn))
}

fn parse_ios_contacts(db_bytes: &[u8]) -> Result<Vec<CanonicalContact>> {
    let (_tmp, conn) = open_temp_sqlite(db_bytes)?;

    let mut label_map: BTreeMap<i64, String> = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT ROWID, value FROM ABMultiValueLabel") {
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?))
        })?;
        for r in rows.flatten() {
            if let Some(val) = r.1 {
                label_map.insert(r.0, clean_ios_label(&val));
            }
        }
    }

    let mut phones_by_person: BTreeMap<i64, Vec<LabeledValue>> = BTreeMap::new();
    let mut emails_by_person: BTreeMap<i64, Vec<LabeledValue>> = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT record_id, property, label, value FROM ABMultiValue WHERE value IS NOT NULL ORDER BY record_id, property, UID",
    ) {
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for (record_id, property, label_id, value) in rows.flatten() {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                continue;
            }
            let label = label_id
                .and_then(|id| label_map.get(&id).cloned())
                .unwrap_or_else(|| "OTHER".to_string());
            let item = LabeledValue {
                label,
                value: trimmed.to_string(),
            };
            match property {
                3 => phones_by_person.entry(record_id).or_default().push(item),
                4 => emails_by_person.entry(record_id).or_default().push(item),
                _ => {}
            }
        }
    }

    let mut stmt = conn.prepare(
        "SELECT ROWID, First, Middle, Last, Organization, Nickname, Note FROM ABPerson ORDER BY ROWID",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Option<String>>(1)?.unwrap_or_default(),
            row.get::<_, Option<String>>(2)?.unwrap_or_default(),
            row.get::<_, Option<String>>(3)?.unwrap_or_default(),
            row.get::<_, Option<String>>(4)?.unwrap_or_default(),
            row.get::<_, Option<String>>(5)?.unwrap_or_default(),
            row.get::<_, Option<String>>(6)?.unwrap_or_default(),
        ))
    })?;

    let mut contacts = Vec::new();
    for row in rows {
        let (rowid, first, middle, last, org, nick, note) = row?;
        let mut phones = phones_by_person.remove(&rowid).unwrap_or_default();
        let mut emails = emails_by_person.remove(&rowid).unwrap_or_default();
        phones.sort();
        phones.dedup();
        emails.sort();
        emails.dedup();

        let display_parts: Vec<&str> = [first.trim(), middle.trim(), last.trim()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        let display_name = if !display_parts.is_empty() {
            display_parts.join(" ")
        } else if !org.trim().is_empty() {
            org.trim().to_string()
        } else if let Some(e) = emails.first() {
            e.value.clone()
        } else if let Some(p) = phones.first() {
            p.value.clone()
        } else {
            format!("Contact-{rowid}")
        };

        let fingerprint = format!(
            "{}|{}|{}|{}|{}|{:?}|{:?}",
            first.trim(),
            middle.trim(),
            last.trim(),
            org.trim(),
            nick.trim(),
            phones,
            emails
        );
        let uid = format!(
            "urn:onix:ios-contact:{}",
            &hash_identifier("onix/ios-contact/v1", &fingerprint)[..16]
        );

        contacts.push(CanonicalContact {
            uid,
            display_name,
            first_name: first.trim().to_string(),
            middle_name: middle.trim().to_string(),
            last_name: last.trim().to_string(),
            organization: org.trim().to_string(),
            nickname: nick.trim().to_string(),
            note: note.trim().to_string(),
            phones,
            emails,
        });
    }

    contacts.sort_by(|a, b| (&a.display_name, &a.uid).cmp(&(&b.display_name, &b.uid)));
    Ok(contacts)
}

fn clean_ios_label(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("_$!<")
        .trim_end_matches(">!$_")
        .to_ascii_uppercase()
}

fn escape_vcard(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "")
        .replace(',', "\\,")
        .replace(';', "\\;")
}

fn render_vcards(contacts: &[CanonicalContact]) -> String {
    // Use vCard 3.0 for universal compatibility with AOSP/GrapheneOS Contacts (`com.android.vcard`),
    // DAVx5, and Linux vdir clients while preserving deterministic RFC UIDs.
    let mut out = String::new();
    for c in contacts {
        out.push_str("BEGIN:VCARD\r\n");
        out.push_str("VERSION:3.0\r\n");
        out.push_str(&format!("UID:{}\r\n", c.uid));
        out.push_str(&format!("FN:{}\r\n", escape_vcard(&c.display_name)));
        out.push_str(&format!(
            "N:{};{};{};;\r\n",
            escape_vcard(&c.last_name),
            escape_vcard(&c.first_name),
            escape_vcard(&c.middle_name)
        ));
        if !c.organization.is_empty() {
            out.push_str(&format!("ORG:{}\r\n", escape_vcard(&c.organization)));
        }
        if !c.nickname.is_empty() {
            out.push_str(&format!("NICKNAME:{}\r\n", escape_vcard(&c.nickname)));
        }
        for p in &c.phones {
            let t = p.label.to_ascii_lowercase();
            out.push_str(&format!("TEL;TYPE={}:{}\r\n", t, escape_vcard(&p.value)));
        }
        for e in &c.emails {
            let t = e.label.to_ascii_lowercase();
            out.push_str(&format!("EMAIL;TYPE={}:{}\r\n", t, escape_vcard(&e.value)));
        }
        if !c.note.is_empty() {
            out.push_str(&format!("NOTE:{}\r\n", escape_vcard(&c.note)));
        }
        out.push_str("END:VCARD\r\n");
    }
    out
}

fn sqlite_table_columns(conn: &Connection, table: &str) -> BTreeSet<String> {
    let mut cols = BTreeSet::new();
    let sql = format!("PRAGMA table_info({table})");
    if let Ok(mut stmt) = conn.prepare(&sql) {
        if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1)) {
            for col in rows.flatten() {
                cols.insert(col.to_ascii_lowercase());
            }
        }
    }
    cols
}

fn parse_ios_calendars(db_bytes: &[u8]) -> Result<Vec<CanonicalCalendarEvent>> {
    let (_tmp, conn) = open_temp_sqlite(db_bytes)?;
    let ci_cols = sqlite_table_columns(&conn, "CalendarItem");
    if ci_cols.is_empty() {
        return Ok(Vec::new());
    }
    let cal_cols = sqlite_table_columns(&conn, "Calendar");
    let loc_cols = sqlite_table_columns(&conn, "Location");

    let uuid_expr = if ci_cols.contains("uuid") {
        "ci.UUID"
    } else if ci_cols.contains("external_id") {
        "ci.external_id"
    } else {
        "NULL"
    };
    let cal_join = if ci_cols.contains("calendar_id") && cal_cols.contains("title") {
        "LEFT JOIN Calendar c ON ci.calendar_id = c.ROWID"
    } else {
        ""
    };
    let cal_title_expr = if !cal_join.is_empty() {
        "COALESCE(c.title, 'Default')"
    } else {
        "'Default'"
    };
    let summary_expr = if ci_cols.contains("summary") {
        "COALESCE(ci.summary, '')"
    } else {
        "''"
    };
    let desc_expr = if ci_cols.contains("description") {
        "COALESCE(ci.description, '')"
    } else {
        "''"
    };
    let (loc_join, loc_expr) = if ci_cols.contains("location") {
        ("", "COALESCE(ci.location, '')")
    } else if ci_cols.contains("location_id") && loc_cols.contains("title") {
        (
            "LEFT JOIN Location loc ON ci.location_id = loc.ROWID",
            "COALESCE(loc.title, '')",
        )
    } else {
        ("", "''")
    };
    let start_expr = if ci_cols.contains("start_date") {
        "COALESCE(ci.start_date, 0)"
    } else {
        "0"
    };
    let end_expr = if ci_cols.contains("end_date") {
        "COALESCE(ci.end_date, 0)"
    } else {
        "0"
    };
    let all_day_expr = if ci_cols.contains("all_day") {
        "COALESCE(ci.all_day, 0)"
    } else {
        "0"
    };

    let sql = format!(
        "SELECT {uuid_expr}, {cal_title_expr}, {summary_expr}, {desc_expr}, \
         {loc_expr}, {start_expr}, {end_expr}, {all_day_expr} \
         FROM CalendarItem ci {cal_join} {loc_join} \
         ORDER BY {start_expr}, {uuid_expr}"
    );
    let mut stmt = conn.prepare(&sql)?;

    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, Option<String>>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, f64>(5)?,
            row.get::<_, f64>(6)?,
            row.get::<_, i64>(7)? != 0,
        ))
    })?;

    let mut events = Vec::new();
    for row in rows {
        let (uuid, cal_name, summary, description, location, start_cd, end_cd, all_day) = row?;
        let start_unix = (start_cd.round() as i64) + APPLE_COREDATA_EPOCH_OFFSET;
        let end_unix = if end_cd > 0.0 {
            (end_cd.round() as i64) + APPLE_COREDATA_EPOCH_OFFSET
        } else {
            start_unix + 3600
        };
        let uid = match uuid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => u.to_string(),
            None => format!(
                "urn:onix:ios-event:{}",
                &hash_identifier(
                    "onix/ios-event/v1",
                    &format!("{cal_name}|{summary}|{start_unix}|{end_unix}")
                )[..16]
            ),
        };
        events.push(CanonicalCalendarEvent {
            uid,
            calendar_name: cal_name,
            summary,
            description,
            location,
            start_unix,
            end_unix,
            all_day,
        });
    }

    events.sort_by(|a, b| (a.start_unix, &a.uid).cmp(&(b.start_unix, &b.uid)));
    Ok(events)
}

fn escape_ical(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "")
        .replace(',', "\\,")
        .replace(';', "\\;")
}

fn format_ical_utc(unix: i64) -> String {
    let dt = Utc
        .timestamp_opt(unix, 0)
        .single()
        .unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap());
    dt.format("%Y%m%dT%H%M%SZ").to_string()
}

fn format_ical_date(unix: i64) -> String {
    let dt = Utc
        .timestamp_opt(unix, 0)
        .single()
        .unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap());
    dt.format("%Y%m%d").to_string()
}

fn render_icalendar(events: &[CanonicalCalendarEvent]) -> String {
    let mut out = String::new();
    out.push_str("BEGIN:VCALENDAR\r\n");
    out.push_str("VERSION:2.0\r\n");
    out.push_str("PRODID:-//OnixResearch//onix-device-transfer//EN\r\n");
    out.push_str("CALSCALE:GREGORIAN\r\n");
    for ev in events {
        out.push_str("BEGIN:VEVENT\r\n");
        out.push_str(&format!("UID:{}\r\n", ev.uid));
        out.push_str(&format!("DTSTAMP:{}\r\n", format_ical_utc(ev.start_unix)));
        if ev.all_day {
            out.push_str(&format!(
                "DTSTART;VALUE=DATE:{}\r\n",
                format_ical_date(ev.start_unix)
            ));
            out.push_str(&format!(
                "DTEND;VALUE=DATE:{}\r\n",
                format_ical_date(ev.end_unix)
            ));
        } else {
            out.push_str(&format!("DTSTART:{}\r\n", format_ical_utc(ev.start_unix)));
            out.push_str(&format!("DTEND:{}\r\n", format_ical_utc(ev.end_unix)));
        }
        out.push_str(&format!("SUMMARY:{}\r\n", escape_ical(&ev.summary)));
        if !ev.description.is_empty() {
            out.push_str(&format!(
                "DESCRIPTION:{}\r\n",
                escape_ical(&ev.description)
            ));
        }
        if !ev.location.is_empty() {
            out.push_str(&format!("LOCATION:{}\r\n", escape_ical(&ev.location)));
        }
        if !ev.calendar_name.is_empty() {
            out.push_str(&format!(
                "CATEGORIES:{}\r\n",
                escape_ical(&ev.calendar_name)
            ));
        }
        out.push_str("END:VEVENT\r\n");
    }
    out.push_str("END:VCALENDAR\r\n");
    out
}

struct MessageExtractStats {
    message_count: usize,
    attachment_count: usize,
}

#[allow(clippy::too_many_arguments)]
fn extract_messages_to_sms_ie(
    db_bytes: &[u8],
    backup: &Backup,
    file_id_index: &BTreeMap<(String, String), String>,
    include_attachments: bool,
    tapback_mode: TapbackMode,
    writer: &mut BundleWriter,
    warnings: &mut Vec<String>,
) -> Result<MessageExtractStats> {
    let (_tmp, conn) = open_temp_sqlite(db_bytes)?;
    let capabilities = Capabilities::determine(&conn)
        .map_err(|e| anyhow::anyhow!("failed to probe sms.db schema capabilities: {e}"))?;
    let handles = Handle::load(&conn)
        .map_err(|e| anyhow::anyhow!("failed to load handles from sms.db: {e}"))?;
    let handle_ids = Handle::ids_by_rowid(handles);
    let chats = Chat::by_rowid(&conn)
        .map_err(|e| anyhow::anyhow!("failed to load chats from sms.db: {e}"))?;

    // Build chat -> participant handle list deterministically for group MMS.
    let mut chat_participants: BTreeMap<i32, Vec<String>> = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT chj.chat_id, h.id FROM chat_handle_join chj JOIN handle h ON chj.handle_id = h.ROWID ORDER BY chj.chat_id, h.id",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i32>(0)?, r.get::<_, String>(1)?))) {
            for (chat_id, hid) in rows.flatten() {
                chat_participants.entry(chat_id).or_default().push(hid);
            }
        }
    }

    let query_ctx = QueryContext::default();
    let mut stmt = Message::stream_rows(&conn, &capabilities, &query_ctx)
        .map_err(|e| anyhow::anyhow!("failed to prepare sms.db message query: {e}"))?;

    struct RawMsgRow {
        timestamp_ms: i64,
        guid: String,
        record: serde_json::Value,
    }

    let mut rows_out: Vec<RawMsgRow> = Vec::new();
    let mut attachment_count = 0usize;
    let mut seen_attachment_paths: BTreeSet<String> = BTreeSet::new();

    for msg_res in Message::rows(&mut stmt, [])
        .map_err(|e| anyhow::anyhow!("failed to stream rows from sms.db: {e}"))?
    {
        let msg = msg_res.map_err(|e| anyhow::anyhow!("failed to decode sms.db row: {e}"))?;

        // Handle iMessage Tapback reactions deterministically.
        let is_tapback = msg
            .associated_message_type
            .is_some_and(|t| (2000..=3006).contains(&t));
        if is_tapback && tapback_mode == TapbackMode::Omit {
            continue;
        }

        let dt: DateTime<Utc> = msg
            .date()
            .unwrap_or_else(|_| Utc.timestamp_opt(0, 0).unwrap());
        let ts_ms = dt.timestamp_millis();
        let ts_sec = dt.timestamp();

        let chat = msg.chat_rowid().and_then(|cid| chats.get(&cid));
        let participants: Vec<String> = msg
            .chat_rowid()
            .and_then(|cid| chat_participants.get(&cid).cloned())
            .unwrap_or_default();

        let peer_address = msg
            .handle_id
            .and_then(|hid| handle_ids.get(&hid).cloned())
            .or_else(|| chat.map(|c| c.name().to_string()))
            .or_else(|| participants.first().cloned())
            .unwrap_or_else(|| "unknown".to_string());

        let mut body_text = msg.text.clone().unwrap_or_default();
        if is_tapback {
            let label = tapback_label(
                msg.associated_message_type.unwrap_or(0),
                msg.associated_message_emoji.as_deref(),
            );
            if body_text.is_empty() {
                body_text = format!("[Reaction: {label}]");
            }
        }

        let mut extracted_parts: Vec<serde_json::Value> = Vec::new();
        if include_attachments && msg.has_attachments() {
            if let Ok(atts) = Attachment::from_message(&conn, &msg, &capabilities) {
                for att in atts {
                    let mime = att.mime_type().as_mime_type();
                    let mime_str = if mime.is_empty() {
                        "application/octet-stream".to_string()
                    } else {
                        mime
                    };
                    if let Some(raw_path) = att.path().and_then(|p| p.to_str()) {
                        let backup_rel = normalize_sms_attachment_rel(raw_path);
                        let matched = file_id_index
                            .get(&("MediaDomain".to_string(), backup_rel.clone()))
                            .map(|fid| ("MediaDomain", fid))
                            .or_else(|| {
                                file_id_index
                                    .get(&("HomeDomain".to_string(), backup_rel.clone()))
                                    .map(|fid| ("HomeDomain", fid))
                            });
                        if let Some((att_domain, fid)) = matched {
                            match backup.get_file(fid).map_err(|e| anyhow::anyhow!("{e}")).and_then(|entry| read_backup_entry(backup, &entry)) {
                                Ok(bytes) => {
                                    let (b3, _) = hash_bytes(&bytes);
                                    let fname = att
                                        .filename()
                                        .and_then(|f| Path::new(f).file_name())
                                        .and_then(|f| f.to_str())
                                        .unwrap_or("attachment.bin");
                                    let safe_fname: String = fname
                                        .chars()
                                        .map(|c| {
                                            if c.is_ascii_alphanumeric()
                                                || c == '.'
                                                || c == '-'
                                                || c == '_'
                                            {
                                                c
                                            } else {
                                                '_'
                                            }
                                        })
                                        .collect();
                                    let bundle_att_path =
                                        format!("messages/attachments/{}_{}", &b3[..16], safe_fname);
                                    if seen_attachment_paths.insert(bundle_att_path.clone()) {
                                        writer.write_file(
                                            FileCategory::MessageAttachments,
                                            &bundle_att_path,
                                            &format!("attachments/{}_{}", &b3[..16], safe_fname),
                                            Some(att_domain.to_string()),
                                            &bytes,
                                            None,
                                        )?;
                                        attachment_count += 1;
                                    }
                                    let mut part = serde_json::json!({
                                        "ct": mime_str,
                                        "cl": safe_fname,
                                        "__onix_bundle_path": bundle_att_path,
                                        "__onix_blake3": b3,
                                    });
                                    if bytes.len() <= MAX_INLINE_MMS_BYTES {
                                        part["binary_data"] = serde_json::Value::String(
                                            base64::engine::general_purpose::STANDARD.encode(&bytes),
                                        );
                                    }
                                    extracted_parts.push(part);
                                }
                                Err(err) => warnings.push(format!(
                                    "failed to decrypt SMS attachment {backup_rel}: {err}"
                                )),
                            }
                        }
                    }
                }
            }
        }

        let is_group = participants.len() > 1;
        let is_mms = is_group || !extracted_parts.is_empty();
        let dedup_key = hash_identifier(
            "onix/sms-dedup/v1",
            &format!("{peer_address}|{ts_ms}|{}|{body_text}", msg.is_from_me),
        );

        let record = if is_mms {
            if !body_text.is_empty() {
                extracted_parts.insert(
                    0,
                    serde_json::json!({
                        "ct": "text/plain",
                        "text": body_text,
                    }),
                );
            }
            let recipients = if participants.is_empty() {
                vec![peer_address.clone()]
            } else {
                participants
            };
            serde_json::json!({
                "date": ts_sec.to_string(),
                "date_sent": ts_sec.to_string(),
                "read": if msg.is_read { "1" } else { "0" },
                "msg_box": if msg.is_from_me { "2" } else { "1" },
                "ct_t": "application/vnd.wap.multipart.related",
                "m_type": if msg.is_from_me { "128" } else { "132" },
                "__sender_address": {
                    "address": if msg.is_from_me { "insert-address-token" } else { &peer_address },
                    "type": "137",
                    "charset": "106"
                },
                "__recipient_addresses": recipients.iter().map(|r| serde_json::json!({
                    "address": r,
                    "type": "151",
                    "charset": "106"
                })).collect::<Vec<_>>(),
                "__parts": extracted_parts,
                "__onix_guid": msg.guid,
                "__onix_service": msg.service.as_deref().unwrap_or("SMS"),
                "__onix_dedup_key": dedup_key,
            })
        } else {
            serde_json::json!({
                "address": peer_address,
                "body": body_text,
                "date": ts_ms.to_string(),
                "date_sent": ts_ms.to_string(),
                "read": if msg.is_read { "1" } else { "0" },
                "type": if msg.is_from_me { "2" } else { "1" },
                "__onix_guid": msg.guid,
                "__onix_service": msg.service.as_deref().unwrap_or("SMS"),
                "__onix_dedup_key": dedup_key,
            })
        };

        rows_out.push(RawMsgRow {
            timestamp_ms: ts_ms,
            guid: msg.guid.clone(),
            record,
        });
    }

    rows_out.sort_by(|a, b| (a.timestamp_ms, &a.guid).cmp(&(b.timestamp_ms, &b.guid)));
    let message_count = rows_out.len();

    let mut ndjson = Vec::new();
    for row in &rows_out {
        serde_json::to_writer(&mut ndjson, &row.record)?;
        ndjson.push(b'\n');
    }

    writer.write_file(
        FileCategory::Messages,
        "messages/messages.ndjson",
        "messages.ndjson",
        Some("HomeDomain".to_string()),
        &ndjson,
        None,
    )?;

    // Also emit a deterministic, Zip64-capable `sms-ie` v2 ZIP (`messages/messages-sms-ie-v2.zip`)
    // directly so `com.github.tmo1.sms_ie` v2.x can import all SMS + MMS + binary attachments
    // without any external post-packer. Every binary MMS part receives a unique `data/pXXXXXX_...`
    // entry because `sms-ie` maps `mmsPartMap[filename] -> insertPartUri` 1-to-1 per part.
    let mut zip_ndjson_file =
        NamedTempFile::new().context("failed to allocate temp sms-ie v2 ndjson")?;
    let mut zip_part_entries: Vec<(String, std::path::PathBuf)> = Vec::new();
    let mut part_idx: usize = 0;

    for row in &rows_out {
        let mut obj = row.record.clone();
        if let Some(map) = obj.as_object_mut() {
            let is_mms = map.contains_key("m_type");
            if is_mms {
                if !map.contains_key("m_id") {
                    if let Some(guid) = map.get("__onix_guid").cloned() {
                        map.insert("m_id".to_string(), guid);
                    }
                }
                if let Some(parts) = map.get_mut("__parts").and_then(|v| v.as_array_mut()) {
                    for part in parts.iter_mut() {
                        if let Some(pmap) = part.as_object_mut() {
                            pmap.remove("binary_data");
                            pmap.remove("__onix_blake3");
                            let bundle_rel = pmap
                                .remove("__onix_bundle_path")
                                .and_then(|v| v.as_str().map(|s| s.to_string()));
                            if let Some(rel) = bundle_rel {
                                let disk_path = writer.root_path().join(&rel);
                                if disk_path.is_file() {
                                    part_idx += 1;
                                    let cl = pmap
                                        .get("cl")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("att.bin");
                                    let mut safe: String = cl
                                        .chars()
                                        .map(|c| {
                                            if c.is_ascii_alphanumeric()
                                                || c == '.'
                                                || c == '-'
                                                || c == '_'
                                            {
                                                c
                                            } else {
                                                '_'
                                            }
                                        })
                                        .collect();
                                    if safe.is_empty() || safe.starts_with('.') {
                                        safe = "att.bin".to_string();
                                    }
                                    if safe.len() > 80 {
                                        safe.truncate(80);
                                    }
                                    let fname = format!("p{part_idx:06}_{safe}");
                                    pmap.insert(
                                        "_data".to_string(),
                                        serde_json::Value::String(fname.clone()),
                                    );
                                    zip_part_entries.push((fname, disk_path));
                                }
                            }
                        }
                    }
                }
            }
            map.retain(|k, _| !k.starts_with("__onix_"));
        }
        serde_json::to_writer(&mut zip_ndjson_file, &obj)?;
        zip_ndjson_file.write_all(b"\n")?;
    }
    zip_ndjson_file.flush()?;

    let zip_tmp = NamedTempFile::new().context("failed to allocate temp sms-ie v2 zip")?;
    {
        let zip_file = zip_tmp.reopen()?;
        let mut zw =
            crate::zip64::DeterministicZipWriter::new(std::io::BufWriter::new(zip_file));
        // Entry #1 MUST be `messages.ndjson` for `sms-ie` v2 `ZipInputStream`.
        zw.add_file("messages.ndjson", zip_ndjson_file.path())?;
        for (fname, disk_path) in &zip_part_entries {
            zw.add_file(&format!("data/{fname}"), disk_path)?;
        }
        zw.finish()?;
    }
    let mut zip_reader = std::io::BufReader::new(zip_tmp.reopen()?);
    writer.write_reader(
        FileCategory::Messages,
        "messages/messages-sms-ie-v2.zip",
        "messages-sms-ie-v2.zip",
        Some("HomeDomain".to_string()),
        &mut zip_reader,
        None,
    )?;

    Ok(MessageExtractStats {
        message_count,
        attachment_count,
    })
}

fn normalize_sms_attachment_rel(raw: &str) -> String {
    let trimmed = raw
        .trim_start_matches("~/")
        .trim_start_matches("/var/mobile/");
    if trimmed.starts_with("Library/SMS/") {
        trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("Library/Messages/") {
        format!("Library/SMS/{rest}")
    } else {
        trimmed.to_string()
    }
}

fn tapback_label(code: i32, emoji: Option<&str>) -> String {
    match code {
        2000 => "Loved".to_string(),
        2001 => "Liked".to_string(),
        2002 => "Disliked".to_string(),
        2003 => "Laughed".to_string(),
        2004 => "Emphasized".to_string(),
        2005 => "Questioned".to_string(),
        2006 => format!("Reacted {}", emoji.unwrap_or("emoji")),
        3000..=3006 => "Removed reaction".to_string(),
        _ => format!("Reaction({code})"),
    }
}

fn parse_ios_call_history(db_bytes: &[u8]) -> Result<Vec<SmsIeCallRecord>> {
    let (_tmp, conn) = open_temp_sqlite(db_bytes)?;
    let cols = sqlite_table_columns(&conn, "ZCALLRECORD");
    if cols.is_empty() {
        return Ok(Vec::new());
    }
    let uid_expr = if cols.contains("zunique_id") {
        "COALESCE(ZUNIQUE_ID, '')"
    } else {
        "''"
    };
    let addr_expr = if cols.contains("zaddress") {
        "CAST(COALESCE(ZADDRESS, '') AS TEXT)"
    } else {
        "''"
    };
    let date_expr = if cols.contains("zdate") {
        "COALESCE(ZDATE, 0)"
    } else {
        "0"
    };
    let dur_expr = if cols.contains("zduration") {
        "COALESCE(ZDURATION, 0)"
    } else {
        "0"
    };
    let orig_expr = if cols.contains("zoriginated") {
        "COALESCE(ZORIGINATED, 0)"
    } else {
        "0"
    };
    let ans_expr = if cols.contains("zanswered") {
        "COALESCE(ZANSWERED, 0)"
    } else {
        "0"
    };
    let sql = format!(
        "SELECT {uid_expr}, {addr_expr}, {date_expr}, {dur_expr}, {orig_expr}, {ans_expr} \
         FROM ZCALLRECORD ORDER BY {date_expr}, {uid_expr}"
    );
    let mut stmt = conn.prepare(&sql)?;

    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, f64>(2)?,
            row.get::<_, f64>(3)?,
            row.get::<_, i64>(4)? != 0,
            row.get::<_, i64>(5)? != 0,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (unique_id, address, date_cd, duration, originated, answered) = row?;
        let date_ms = ((date_cd + APPLE_COREDATA_EPOCH_OFFSET as f64) * 1000.0).round() as i64;
        // Android CallLog.Calls: 1 = INCOMING, 2 = OUTGOING, 3 = MISSED
        let call_type = if originated {
            "2"
        } else if answered {
            "1"
        } else {
            "3"
        };
        let uid = if unique_id.trim().is_empty() {
            hash_identifier("onix/ios-call/v1", &format!("{address}|{date_ms}|{call_type}"))
        } else {
            unique_id
        };
        out.push(SmsIeCallRecord {
            number: address,
            date: date_ms.to_string(),
            duration: (duration.round() as i64).to_string(),
            call_type: call_type.to_string(),
            __onix_unique_id: uid,
        });
    }

    out.sort_by(|a, b| (&a.date, &a.__onix_unique_id).cmp(&(&b.date, &b.__onix_unique_id)));
    Ok(out)
}

struct AppInventoryStats {
    total_ios: usize,
    mapped_android: usize,
    mapped_nixos: usize,
    unmapped: usize,
}

fn emit_app_inventory(
    backup: &Backup,
    live_apps: &BTreeMap<String, String>,
    policy: &TransferPolicy,
    writer: &mut BundleWriter,
) -> Result<AppInventoryStats> {
    let mappings: BTreeMap<String, AppMapping> = policy.effective_app_mappings();

    // Merge apps from backup Manifest.plist and live installation_proxy deterministically.
    // Filter out PluginKit extensions (`Data/PluginKitPlugin`), AppGroups (`Shared/AppGroup`),
    // and unmapped `com.apple.*` system containers so the inventory reflects real user apps.
    let mut ios_apps: BTreeMap<String, (Option<String>, String)> = BTreeMap::new();
    for app in backup.apps() {
        let is_top_level =
            app.container_class == "Data/Application" || app.container_class == "User";
        let is_explicitly_mapped = mappings.contains_key(&app.bundle_id);
        let is_apple_system = app.bundle_id.starts_with("com.apple.");
        if (!is_top_level && !is_explicitly_mapped) || (is_apple_system && !is_explicitly_mapped) {
            continue;
        }
        ios_apps.insert(
            app.bundle_id.clone(),
            (app.bundle_version.clone(), app.container_class.clone()),
        );
    }
    for (bundle_id, version) in live_apps {
        if bundle_id.starts_with("com.apple.") && !mappings.contains_key(bundle_id) {
            continue;
        }
        ios_apps
            .entry(bundle_id.clone())
            .or_insert_with(|| (non_empty(version), "User".to_string()));
    }

    let mut records = Vec::new();
    let mut obtainium_apps = Vec::new();
    let mut seen_android_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut nixos_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut unmapped_apps = Vec::new();
    let mut ncl_entries = Vec::new();

    for (bundle_id, (version, container_class)) in &ios_apps {
        if let Some(m) = mappings.get(bundle_id) {
            let android_pkg = m.android.as_ref().map(|a| a.package_id.clone());
            if let Some(android) = &m.android {
                if seen_android_pkgs.insert(android.package_id.clone()) {
                    obtainium_apps.push(ObtainiumExportApp {
                        id: android.package_id.clone(),
                        url: android.url.clone(),
                        author: "onix-device-transfer".to_string(),
                        name: android.name.clone(),
                        additional_settings: "{}".to_string(),
                    });
                    ncl_entries.push(format!(
                        "  \"{}\" = {{\n    name = \"{}\",\n    url = \"{}\",\n  }},",
                        android.package_id,
                        android.name.replace('"', "\\\""),
                        android.url.replace('"', "\\\"")
                    ));
                }
            }
            if let Some(nix_pkg) = &m.nixos_package {
                nixos_pkgs.insert(nix_pkg.clone());
            }
            records.push(IosAppRecord {
                bundle_id: bundle_id.clone(),
                version: version.clone(),
                container_class: container_class.clone(),
                mapped: true,
                android_package_id: android_pkg,
                nixos_package: m.nixos_package.clone(),
                migration_note: non_empty(&m.migration_note),
            });
        } else {
            unmapped_apps.push(serde_json::json!({
                "bundle_id": bundle_id,
                "version": version,
                "container_class": container_class,
            }));
            records.push(IosAppRecord {
                bundle_id: bundle_id.clone(),
                version: version.clone(),
                container_class: container_class.clone(),
                mapped: false,
                android_package_id: None,
                nixos_package: None,
                migration_note: None,
            });
        }
    }

    obtainium_apps.sort_by(|a, b| a.id.cmp(&b.id));
    ncl_entries.sort();

    let mut ios_json = serde_json::to_vec_pretty(&records)?;
    ios_json.push(b'\n');
    writer.write_file(
        FileCategory::Apps,
        "apps/ios_apps.json",
        "ios_apps.json",
        None,
        &ios_json,
        None,
    )?;

    let mut obt_json = serde_json::to_vec_pretty(&ObtainiumExport {
        apps: obtainium_apps.clone(),
    })?;
    obt_json.push(b'\n');
    writer.write_file(
        FileCategory::Apps,
        "apps/obtainium.json",
        "obtainium.json",
        None,
        &obt_json,
        None,
    )?;

    let ncl_snippet = format!(
        "# Generated by onix-transfer from iPhone app inventory.\n# Paste into OnixOS modules/android-apps.ncl role settings.\n{{\n{}\n}}\n",
        ncl_entries.join("\n")
    );
    writer.write_file(
        FileCategory::Apps,
        "apps/android-apps-snippet.ncl",
        "android-apps-snippet.ncl",
        None,
        ncl_snippet.as_bytes(),
        None,
    )?;

    let nixos_vec: Vec<String> = nixos_pkgs.into_iter().collect();
    let mut nix_json = serde_json::to_vec_pretty(&nixos_vec)?;
    nix_json.push(b'\n');
    writer.write_file(
        FileCategory::Apps,
        "apps/nixos-packages.json",
        "nixos-packages.json",
        None,
        &nix_json,
        None,
    )?;

    let mut unmapped_json = serde_json::to_vec_pretty(&unmapped_apps)?;
    unmapped_json.push(b'\n');
    writer.write_file(
        FileCategory::Apps,
        "apps/unmapped_apps.json",
        "unmapped_apps.json",
        None,
        &unmapped_json,
        None,
    )?;

    Ok(AppInventoryStats {
        total_ios: records.len(),
        mapped_android: obtainium_apps.len(),
        mapped_nixos: nixos_vec.len(),
        unmapped: unmapped_apps.len(),
    })
}
