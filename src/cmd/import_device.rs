// SPDX-License-Identifier: GPL-3.0-or-later
//! Headless, zero-tap, idempotent Android / GrapheneOS ContentProvider importer over ADB.
//!
//! Uses `com.android.shell`'s granted `WRITE_CONTACTS`, `WRITE_CALENDAR`, and `WRITE_CALL_LOG`
//! permissions to insert Contacts, Calendars, and Call History directly into Android's
//! providers with deterministic idempotency keys (`sync1` / `_sync_id` / `(number, date, type)`).
//!
//! Reads canonical `contacts.json`, `calendars.ics`, and `calls.json` either from a local
//! `--bundle <dir>` or directly from the staged `/sdcard/Download/<staging_subdir>/` on the
//! device (so it works even if local staging storage is offline).

use crate::policy::{TargetKind, load_policy};
use crate::target::shell_single_quote;
use anyhow::{Context, Result, bail};
use chrono::{NaiveDate, NaiveDateTime, TimeZone, Utc};
use clap::{Args as ClapArgs, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceImportKind {
    Contacts,
    Calendars,
    Calls,
    All,
}

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Which data classes to import headlessly via Android ContentProviders
    #[arg(long, value_enum, default_value_t = DeviceImportKind::All)]
    pub kind: DeviceImportKind,

    /// Optional local `onix-transfer-bundle-v1` directory; when omitted, reads staged files directly from the Pixel
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// Transfer policy file (.ncl or .json)
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Optional ADB serial override
    #[arg(long, short = 's')]
    pub serial: Option<String>,

    /// Android / GrapheneOS user profile ID override (default from policy, 0 = Owner)
    #[arg(long)]
    pub user: Option<u32>,

    /// Compute idempotent import plan without mutating Android ContentProviders
    #[arg(long)]
    pub dry_run: bool,

    /// Emit machine-readable JSON report
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryImportReport {
    pub category: String,
    pub total_in_bundle: usize,
    pub already_present: usize,
    pub inserted: usize,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceImportReport {
    pub schema: String,
    pub user_id: u32,
    pub dry_run: bool,
    pub categories: Vec<CategoryImportReport>,
}

#[derive(Debug, Clone, Deserialize)]
struct StagedContact {
    uid: String,
    display_name: String,
    first_name: String,
    middle_name: String,
    last_name: String,
    organization: String,
    nickname: String,
    note: String,
    phones: Vec<StagedLabeledValue>,
    emails: Vec<StagedLabeledValue>,
}

#[derive(Debug, Clone, Deserialize)]
struct StagedLabeledValue {
    label: String,
    value: String,
}

#[derive(Debug, Clone, Deserialize)]
struct StagedCall {
    number: String,
    date: String,
    duration: String,
    #[serde(rename = "type")]
    call_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIcalEvent {
    pub uid: String,
    pub summary: String,
    pub description: String,
    pub location: String,
    pub dtstart_ms: i64,
    pub dtend_ms: i64,
    pub all_day: bool,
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
        .with_context(|| format!("failed to run `adb shell`"))?;
    if !out.status.success() {
        bail!(
            "`adb shell` failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn read_source_bytes(
    bundle: Option<&Path>,
    serial: Option<&str>,
    staging_subdir: &str,
    rel_bundle_path: &str,
) -> Result<Vec<u8>> {
    if let Some(dir) = bundle {
        let p = dir.join(rel_bundle_path);
        return fs::read(&p).with_context(|| format!("failed to read {}", p.display()));
    }
    let remote = format!("/sdcard/Download/{staging_subdir}/{rel_bundle_path}");
    let out = adb_cmd(serial)
        .arg("exec-out")
        .arg("cat")
        .arg(&remote)
        .output()
        .with_context(|| format!("failed to read `{remote}` from device via adb"))?;
    if !out.status.success() {
        bail!(
            "failed to read `{remote}` from device: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

fn run_remote_script(serial: Option<&str>, script_name: &str, script_body: &str) -> Result<String> {
    let mut tmp = tempfile::NamedTempFile::new()?;
    tmp.write_all(script_body.as_bytes())?;
    tmp.flush()?;

    let remote_path = format!("/data/local/tmp/{script_name}");
    let push = adb_cmd(serial)
        .arg("push")
        .arg(tmp.path())
        .arg(&remote_path)
        .output()
        .context("failed to push on-device import script")?;
    if !push.status.success() {
        bail!(
            "failed to push `{remote_path}`: {}",
            String::from_utf8_lossy(&push.stderr).trim()
        );
    }

    let exec_res = adb_shell(serial, &format!("sh {remote_path}"));
    let _ = adb_shell(serial, &format!("rm -f {remote_path}"));
    exec_res
}

fn sanitize_content_value(s: &str) -> String {
    // Android `content` CLI splits `--bind col:type:val` on unescaped colons,
    // so escape backslashes first, then literal colons as `\:`.
    s.replace('\0', "")
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\\', "\\\\")
        .replace(':', "\\:")
}

fn bind_str(col: &str, val: &str) -> String {
    let clean = sanitize_content_value(val);
    format!("--bind {}", shell_single_quote(&format!("{col}:s:{clean}")))
}

fn phone_type_code(label: &str) -> i32 {
    match label.to_ascii_uppercase().as_str() {
        "HOME" => 1,
        "MOBILE" | "IPHONE" | "CELL" => 2,
        "WORK" => 3,
        "MAIN" => 12,
        _ => 7, // TYPE_OTHER
    }
}

fn email_type_code(label: &str) -> i32 {
    match label.to_ascii_uppercase().as_str() {
        "HOME" => 1,
        "WORK" => 2,
        _ => 3, // TYPE_OTHER
    }
}

fn parse_existing_column_values(stdout: &str, key: &str) -> BTreeSet<String> {
    let prefix = format!("{key}=");
    let mut set = BTreeSet::new();
    for line in stdout.lines() {
        if let Some(idx) = line.find(&prefix) {
            let rest = &line[idx + prefix.len()..];
            let val = rest.split(", ").next().unwrap_or(rest).trim();
            if !val.is_empty() && val != "NULL" {
                set.insert(val.to_string());
            }
        }
    }
    set
}

fn import_contacts_headless(
    bundle: Option<&Path>,
    serial: Option<&str>,
    user_id: u32,
    staging_subdir: &str,
    dry_run: bool,
) -> Result<CategoryImportReport> {
    let bytes = read_source_bytes(bundle, serial, staging_subdir, "contacts/contacts.json")?;
    let contacts: Vec<StagedContact> =
        serde_json::from_slice(&bytes).context("failed to parse contacts/contacts.json")?;

    let existing_out = adb_shell(
        serial,
        &format!(
            "content query --user {user_id} --uri content://com.android.contacts/raw_contacts --projection sync1"
        ),
    )?;
    let existing = parse_existing_column_values(&existing_out, "sync1");

    let mut to_insert = Vec::new();
    let mut already_present = 0usize;
    for c in &contacts {
        if existing.contains(&c.uid) {
            already_present += 1;
        } else {
            to_insert.push(c);
        }
    }

    if dry_run || to_insert.is_empty() {
        return Ok(CategoryImportReport {
            category: "contacts".to_string(),
            total_in_bundle: contacts.len(),
            already_present,
            inserted: if dry_run { 0 } else { to_insert.len() },
            dry_run,
        });
    }

    let mut script = String::from("#!/system/bin/sh\n");
    for c in &to_insert {
        let uid_q = shell_single_quote(&c.uid);
        // Insert as local device raw_contact (null account_name/account_type -> visible in AOSP Contacts immediately)
        // with caller_is_syncadapter=true so sync1 stores our deterministic UID for idempotency.
        script.push_str(&format!(
            "content insert --user {user_id} --uri 'content://com.android.contacts/raw_contacts?caller_is_syncadapter=true' --bind account_name:n: --bind account_type:n: {}\n",
            bind_str("sync1", &c.uid)
        ));
        script.push_str(&format!(
            "RID=$(content query --user {user_id} --uri content://com.android.contacts/raw_contacts --projection _id --where \"sync1='{uid}'\" | sed -n 's/.*_id=\\([0-9][0-9]*\\).*/\\1/p' | head -n 1)\n",
            uid = c.uid.replace('\'', "''")
        ));
        script.push_str("if [ -n \"$RID\" ]; then\n");
        script.push_str(&format!(
            "  content insert --user {user_id} --uri content://com.android.contacts/data --bind raw_contact_id:i:\"$RID\" --bind mimetype:s:vnd.android.cursor.item/name {} {} {} {}\n",
            bind_str("data1", &c.display_name),
            bind_str("data2", &c.first_name),
            bind_str("data3", &c.last_name),
            bind_str("data5", &c.middle_name),
        ));
        if !c.organization.is_empty() {
            script.push_str(&format!(
                "  content insert --user {user_id} --uri content://com.android.contacts/data --bind raw_contact_id:i:\"$RID\" --bind mimetype:s:vnd.android.cursor.item/organization {}\n",
                bind_str("data1", &c.organization),
            ));
        }
        if !c.nickname.is_empty() {
            script.push_str(&format!(
                "  content insert --user {user_id} --uri content://com.android.contacts/data --bind raw_contact_id:i:\"$RID\" --bind mimetype:s:vnd.android.cursor.item/nickname {}\n",
                bind_str("data1", &c.nickname),
            ));
        }
        if !c.note.is_empty() {
            script.push_str(&format!(
                "  content insert --user {user_id} --uri content://com.android.contacts/data --bind raw_contact_id:i:\"$RID\" --bind mimetype:s:vnd.android.cursor.item/note {}\n",
                bind_str("data1", &c.note),
            ));
        }
        for p in &c.phones {
            let ptype = phone_type_code(&p.label);
            script.push_str(&format!(
                "  content insert --user {user_id} --uri content://com.android.contacts/data --bind raw_contact_id:i:\"$RID\" --bind mimetype:s:vnd.android.cursor.item/phone_v2 {} --bind data2:i:{ptype}\n",
                bind_str("data1", &p.value),
            ));
        }
        for e in &c.emails {
            let etype = email_type_code(&e.label);
            script.push_str(&format!(
                "  content insert --user {user_id} --uri content://com.android.contacts/data --bind raw_contact_id:i:\"$RID\" --bind mimetype:s:vnd.android.cursor.item/email_v2 {} --bind data2:i:{etype}\n",
                bind_str("data1", &e.value),
            ));
        }
        script.push_str(&format!("else echo \"WARN missing RID for\" {uid_q} >&2; fi\n"));
    }

    run_remote_script(serial, "onix-import-contacts.sh", &script)?;

    Ok(CategoryImportReport {
        category: "contacts".to_string(),
        total_in_bundle: contacts.len(),
        already_present,
        inserted: to_insert.len(),
        dry_run: false,
    })
}

/// Pure RFC 5545 parser for canonical `calendars.ics` emitted by `onix-transfer`.
pub fn parse_icalendar_events(ics: &str) -> Vec<ParsedIcalEvent> {
    let mut events = Vec::new();
    let mut in_event = false;
    let mut uid = String::new();
    let mut summary = String::new();
    let mut description = String::new();
    let mut location = String::new();
    let mut dtstart_ms = 0i64;
    let mut dtend_ms = 0i64;
    let mut all_day = false;

    for raw_line in ics.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line == "BEGIN:VEVENT" {
            in_event = true;
            uid.clear();
            summary.clear();
            description.clear();
            location.clear();
            dtstart_ms = 0;
            dtend_ms = 0;
            all_day = false;
            continue;
        }
        if line == "END:VEVENT" {
            if in_event && !uid.is_empty() {
                if dtend_ms <= dtstart_ms {
                    dtend_ms = dtstart_ms + if all_day { 86_400_000 } else { 3_600_000 };
                }
                events.push(ParsedIcalEvent {
                    uid: uid.clone(),
                    summary: unescape_ical(&summary),
                    description: unescape_ical(&description),
                    location: unescape_ical(&location),
                    dtstart_ms,
                    dtend_ms,
                    all_day,
                });
            }
            in_event = false;
            continue;
        }
        if !in_event {
            continue;
        }
        if let Some(v) = line.strip_prefix("UID:") {
            uid = v.to_string();
        } else if let Some(v) = line.strip_prefix("SUMMARY:") {
            summary = v.to_string();
        } else if let Some(v) = line.strip_prefix("DESCRIPTION:") {
            description = v.to_string();
        } else if let Some(v) = line.strip_prefix("LOCATION:") {
            location = v.to_string();
        } else if let Some(v) = line.strip_prefix("DTSTART;VALUE=DATE:") {
            all_day = true;
            dtstart_ms = parse_ical_date_ms(v).unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("DTEND;VALUE=DATE:") {
            dtend_ms = parse_ical_date_ms(v).unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("DTSTART:") {
            dtstart_ms = parse_ical_utc_ms(v).unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("DTEND:") {
            dtend_ms = parse_ical_utc_ms(v).unwrap_or(0);
        }
    }
    events
}

fn unescape_ical(s: &str) -> String {
    s.replace("\\n", "\n")
        .replace("\\,", ",")
        .replace("\\;", ";")
        .replace("\\\\", "\\")
}

fn parse_ical_utc_ms(s: &str) -> Option<i64> {
    let dt = NaiveDateTime::parse_from_str(s.trim(), "%Y%m%dT%H%M%SZ").ok()?;
    Some(Utc.from_utc_datetime(&dt).timestamp_millis())
}

fn parse_ical_date_ms(s: &str) -> Option<i64> {
    let d = NaiveDate::parse_from_str(s.trim(), "%Y%m%d").ok()?;
    let dt = d.and_hms_opt(0, 0, 0)?;
    Some(Utc.from_utc_datetime(&dt).timestamp_millis())
}

fn parse_first_id(stdout: &str) -> Option<i64> {
    for line in stdout.lines() {
        if let Some(idx) = line.find("_id=") {
            let rest = &line[idx + 4..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(id) = digits.parse::<i64>() {
                return Some(id);
            }
        }
    }
    None
}

fn import_calendars_headless(
    bundle: Option<&Path>,
    serial: Option<&str>,
    user_id: u32,
    staging_subdir: &str,
    dry_run: bool,
) -> Result<CategoryImportReport> {
    let bytes = read_source_bytes(bundle, serial, staging_subdir, "calendars/calendars.ics")?;
    let ics = String::from_utf8_lossy(&bytes);
    let events = parse_icalendar_events(&ics);

    let cal_uri = "content://com.android.calendar/calendars?caller_is_syncadapter=true&account_name=onix-transfer&account_type=LOCAL";
    let ev_uri = "content://com.android.calendar/events?caller_is_syncadapter=true&account_name=onix-transfer&account_type=LOCAL";

    let cal_query = adb_shell(
        serial,
        &format!(
            "content query --user {user_id} --uri content://com.android.calendar/calendars --projection _id --where \"account_name='onix-transfer' AND account_type='LOCAL'\""
        ),
    )?;
    let mut cal_id = parse_first_id(&cal_query);

    let existing = if let Some(cid) = cal_id {
        let out = adb_shell(
            serial,
            &format!(
                "content query --user {user_id} --uri content://com.android.calendar/events --projection _sync_id --where \"calendar_id={cid}\""
            ),
        )?;
        parse_existing_column_values(&out, "_sync_id")
    } else {
        BTreeSet::new()
    };

    let mut to_insert = Vec::new();
    let mut already_present = 0usize;
    for ev in &events {
        if existing.contains(&ev.uid) {
            already_present += 1;
        } else {
            to_insert.push(ev);
        }
    }

    if dry_run || to_insert.is_empty() {
        return Ok(CategoryImportReport {
            category: "calendars".to_string(),
            total_in_bundle: events.len(),
            already_present,
            inserted: if dry_run { 0 } else { to_insert.len() },
            dry_run,
        });
    }

    if cal_id.is_none() {
        adb_shell(
            serial,
            &format!(
                "content insert --user {user_id} --uri '{cal_uri}' \
                 --bind account_name:s:onix-transfer --bind account_type:s:LOCAL \
                 --bind name:s:'iPhone Transfer' --bind calendar_displayName:s:'iPhone Transfer' \
                 --bind calendar_color:i:-12627531 --bind calendar_access_level:i:700 \
                 --bind ownerAccount:s:onix-transfer --bind calendar_timezone:s:UTC \
                 --bind visible:i:1 --bind sync_events:i:1"
            ),
        )?;
        let q2 = adb_shell(
            serial,
            &format!(
                "content query --user {user_id} --uri content://com.android.calendar/calendars --projection _id --where \"account_name='onix-transfer' AND account_type='LOCAL'\""
            ),
        )?;
        cal_id = parse_first_id(&q2);
    }

    let cid = cal_id.ok_or_else(|| anyhow::anyhow!("failed to create or locate local onix-transfer calendar"))?;

    let mut script = String::from("#!/system/bin/sh\n");
    for ev in &to_insert {
        let all_day_int = if ev.all_day { 1 } else { 0 };
        script.push_str(&format!(
            "content insert --user {user_id} --uri '{ev_uri}' --bind calendar_id:i:{cid} {} {} {} {} --bind dtstart:l:{} --bind dtend:l:{} --bind allDay:i:{all_day_int} --bind eventTimezone:s:UTC\n",
            bind_str("_sync_id", &ev.uid),
            bind_str("title", &ev.summary),
            bind_str("description", &ev.description),
            bind_str("eventLocation", &ev.location),
            ev.dtstart_ms,
            ev.dtend_ms,
        ));
    }

    run_remote_script(serial, "onix-import-calendars.sh", &script)?;

    Ok(CategoryImportReport {
        category: "calendars".to_string(),
        total_in_bundle: events.len(),
        already_present,
        inserted: to_insert.len(),
        dry_run: false,
    })
}

fn parse_existing_calls(stdout: &str) -> BTreeSet<(String, String, String)> {
    let mut set = BTreeSet::new();
    for line in stdout.lines() {
        let mut number = String::new();
        let mut date = String::new();
        let mut ctype = String::new();
        for part in line.split(", ") {
            let trimmed = part.trim();
            if let Some(v) = trimmed.strip_prefix("number=") {
                number = v.to_string();
            } else if let Some(idx) = trimmed.find("number=") {
                number = trimmed[idx + 7..].to_string();
            }
            if let Some(v) = trimmed.strip_prefix("date=") {
                date = v.to_string();
            }
            if let Some(v) = trimmed.strip_prefix("type=") {
                ctype = v.to_string();
            }
        }
        if !date.is_empty() {
            set.insert((number, date, ctype));
        }
    }
    set
}

fn import_calls_headless(
    bundle: Option<&Path>,
    serial: Option<&str>,
    user_id: u32,
    staging_subdir: &str,
    dry_run: bool,
) -> Result<CategoryImportReport> {
    let bytes = read_source_bytes(bundle, serial, staging_subdir, "calls/calls.json")?;
    let calls: Vec<StagedCall> =
        serde_json::from_slice(&bytes).context("failed to parse calls/calls.json")?;

    let existing_out = adb_shell(
        serial,
        &format!(
            "content query --user {user_id} --uri content://call_log/calls --projection number:date:type"
        ),
    )?;
    let existing = parse_existing_calls(&existing_out);

    let mut to_insert = Vec::new();
    let mut already_present = 0usize;
    for c in &calls {
        let key = (c.number.clone(), c.date.clone(), c.call_type.clone());
        if existing.contains(&key) {
            already_present += 1;
        } else {
            to_insert.push(c);
        }
    }

    if dry_run || to_insert.is_empty() {
        return Ok(CategoryImportReport {
            category: "calls".to_string(),
            total_in_bundle: calls.len(),
            already_present,
            inserted: if dry_run { 0 } else { to_insert.len() },
            dry_run,
        });
    }

    let mut script = String::from("#!/system/bin/sh\n");
    for c in &to_insert {
        let date_l: i64 = c.date.parse().unwrap_or(0);
        let dur_l: i64 = c.duration.parse().unwrap_or(0);
        let type_i: i32 = c.call_type.parse().unwrap_or(1);
        script.push_str(&format!(
            "content insert --user {user_id} --uri content://call_log/calls {} --bind date:l:{date_l} --bind duration:l:{dur_l} --bind type:i:{type_i} --bind new:i:0\n",
            bind_str("number", &c.number),
        ));
    }

    run_remote_script(serial, "onix-import-calls.sh", &script)?;

    Ok(CategoryImportReport {
        category: "calls".to_string(),
        total_in_bundle: calls.len(),
        already_present,
        inserted: to_insert.len(),
        dry_run: false,
    })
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
        bail!("`import-device` is only supported for grapheneos_adb targets");
    }

    let serial = policy.target.adb_serial.as_deref();
    let user_id = policy.target.android_user_id;
    let subdir = &policy.target.staging_subdir;
    let bundle = args.bundle.as_deref();

    let mut categories = Vec::new();
    match args.kind {
        DeviceImportKind::Contacts => {
            categories.push(import_contacts_headless(
                bundle,
                serial,
                user_id,
                subdir,
                args.dry_run,
            )?);
        }
        DeviceImportKind::Calendars => {
            categories.push(import_calendars_headless(
                bundle,
                serial,
                user_id,
                subdir,
                args.dry_run,
            )?);
        }
        DeviceImportKind::Calls => {
            categories.push(import_calls_headless(
                bundle,
                serial,
                user_id,
                subdir,
                args.dry_run,
            )?);
        }
        DeviceImportKind::All => {
            categories.push(import_contacts_headless(
                bundle,
                serial,
                user_id,
                subdir,
                args.dry_run,
            )?);
            categories.push(import_calendars_headless(
                bundle,
                serial,
                user_id,
                subdir,
                args.dry_run,
            )?);
            categories.push(import_calls_headless(
                bundle,
                serial,
                user_id,
                subdir,
                args.dry_run,
            )?);
        }
    }

    let report = DeviceImportReport {
        schema: "onix-transfer-device-import-v1".to_string(),
        user_id,
        dry_run: args.dry_run,
        categories,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Headless device import (user {}, {}):",
            report.user_id,
            if report.dry_run { "DRY RUN" } else { "APPLIED" }
        );
        for c in &report.categories {
            println!(
                "  {:<10} total={}, already_present={}, inserted={}",
                c.category, c.total_in_bundle, c.already_present, c.inserted
            );
        }
    }
    Ok(())
}
