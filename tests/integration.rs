// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end deterministic tests for `onix-transfer`:
//!   1. Synthetic iOS backup extraction via `crabapple` + `imessage-database`
//!      (media, voice memos, contacts vCard 4.0, calendars iCal, SMS/MMS `sms-ie` NDJSON,
//!      call logs, Obtainium + OnixOS + NixOS app mappings)
//!   2. Byte-for-byte determinism check across repeated runs
//!   3. Bundle integrity & tamper/symlink rejection
//!   4. Target-agnostic planning (`GrapheneosAdb` + `MobileNixosSsh`), idempotency, collision `Fail`
//!   5. Full CLI `apply` + `verify` against a mock `adb` binary + redacted operation ledger check
//!   6. Nickel policy loading (`examples/iphone-to-pixel-grapheneos.ncl`)

use crabapple::Authentication;
use onix_transfer::bundle::{load_and_verify_bundle, sanitize_relative_path};
use onix_transfer::policy::{CollisionPolicy, TargetKind, TransferPolicy, load_policy};
use onix_transfer::source::ios_backup::extract_ios_backup_to_bundle;
use onix_transfer::target::{
    PlannedActionKind, TargetObservations, build_transfer_plan, verify_against_observations,
};
use plist::{Dictionary, Uid, Value};
use rusqlite::Connection;
use sha1::{Digest as _, Sha1};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

/// Build a realistic unencrypted iOS backup fixture readable natively by `crabapple::Backup::open`.
fn build_synthetic_ios_backup(root: &Path) -> PathBuf {
    let udid = "00008110-001122334455667E";
    let backup_dir = root.join(udid);
    fs::create_dir_all(&backup_dir).unwrap();

    // 1. Manifest.plist
    let mut lockdown = Dictionary::new();
    lockdown.insert("BuildVersion".into(), Value::String("22C152".into()));
    lockdown.insert("DeviceName".into(), Value::String("Test iPhone".into()));
    lockdown.insert("ProductType".into(), Value::String("iPhone16,1".into()));
    lockdown.insert("ProductVersion".into(), Value::String("18.2".into()));
    lockdown.insert("SerialNumber".into(), Value::String("C02TEST0001".into()));
    lockdown.insert("UniqueDeviceID".into(), Value::String(udid.into()));

    let mut apps = Dictionary::new();
    for (bid, ver, class) in [
        ("org.whispersystems.signal", "7.30", "Data/Application"),
        ("com.bitwarden.mobile", "2025.1", "Data/Application"),
        ("com.vendor.unmappedapp", "1.0.0", "Data/Application"),
        ("com.apple.MobileSMS", "18.2", "Data/Application"),
        ("com.apple.SomeSystemDaemon", "18.2", "Data/Application"),
        ("org.whispersystems.signal.ShareExtension", "7.30", "Data/PluginKitPlugin"),
        ("group.org.whispersystems.signal", "7.30", "Shared/AppGroup"),
    ] {
        let mut ad = Dictionary::new();
        ad.insert("CFBundleVersion".into(), Value::String(ver.into()));
        ad.insert(
            "ContainerContentClass".into(),
            Value::String(class.into()),
        );
        ad.insert("Path".into(), Value::String(format!("/var/mobile/{bid}")));
        apps.insert(bid.into(), Value::Dictionary(ad));
    }

    let mut manifest_plist = Dictionary::new();
    manifest_plist.insert("IsEncrypted".into(), Value::Boolean(false));
    manifest_plist.insert("Lockdown".into(), Value::Dictionary(lockdown));
    manifest_plist.insert("Applications".into(), Value::Dictionary(apps));
    manifest_plist.insert("Version".into(), Value::String("10.0".into()));
    Value::Dictionary(manifest_plist)
        .to_file_binary(backup_dir.join("Manifest.plist"))
        .unwrap();

    // 2. Build the SQLite databases in memory/tempfiles and serialize their bytes.
    let tmp_dbs = TempDir::new().unwrap();
    let addr_bytes = create_addressbook_db(&tmp_dbs.path().join("AddressBook.sqlitedb"));
    let cal_bytes = create_calendar_db(&tmp_dbs.path().join("Calendar.sqlitedb"));
    let sms_bytes = create_sms_db(&tmp_dbs.path().join("sms.db"));
    let call_bytes = create_call_history_db(&tmp_dbs.path().join("CallHistory.storedata"));

    // 3. Create Manifest.db and populate hashed backup blobs.
    let mdb = Connection::open(backup_dir.join("Manifest.db")).unwrap();
    mdb.execute(
        "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)",
        [],
    )
    .unwrap();

    let files_to_insert: Vec<(&str, &str, Vec<u8>, u64)> = vec![
        (
            "CameraRollDomain",
            "Media/DCIM/100APPLE/IMG_0001.HEIC",
            b"fake-heic-photo-bytes-deterministic".to_vec(),
            1_735_000_000,
        ),
        (
            "MediaDomain",
            "Media/Recordings/20260101_memo.m4a",
            b"fake-m4a-voice-memo-bytes".to_vec(),
            1_735_100_000,
        ),
        (
            "HomeDomain",
            "Library/AddressBook/AddressBook.sqlitedb",
            addr_bytes,
            1_735_200_000,
        ),
        (
            "HomeDomain",
            "Library/Calendar/Calendar.sqlitedb",
            cal_bytes,
            1_735_200_000,
        ),
        (
            "HomeDomain",
            "Library/SMS/sms.db",
            sms_bytes,
            1_735_200_000,
        ),
        (
            "MediaDomain",
            "Library/SMS/Attachments/ab/01/hello.jpg",
            b"fake-mms-jpeg-attachment".to_vec(),
            1_735_200_000,
        ),
        (
            "HomeDomain",
            "Library/CallHistoryDB/CallHistory.storedata",
            call_bytes,
            1_735_200_000,
        ),
    ];

    for (domain, rel_path, bytes, mtime) in files_to_insert {
        let mut sha = Sha1::new();
        sha.update(format!("{domain}-{rel_path}").as_bytes());
        let file_id = hex::encode(sha.finalize());

        let shard = backup_dir.join(&file_id[..2]);
        fs::create_dir_all(&shard).unwrap();
        fs::write(shard.join(&file_id), &bytes).unwrap();

        let mbfile_blob = make_mbfile_plist(bytes.len() as u64, mtime);
        mdb.execute(
            "INSERT INTO Files (fileID, domain, relativePath, flags, file) VALUES (?1, ?2, ?3, 1, ?4)",
            rusqlite::params![file_id, domain, rel_path, mbfile_blob],
        )
        .unwrap();
    }

    backup_dir
}

fn make_mbfile_plist(size: u64, mtime: u64) -> Vec<u8> {
    let mut file_obj = Dictionary::new();
    file_obj.insert("LastModified".into(), Value::Integer(mtime.into()));
    file_obj.insert("Flags".into(), Value::Integer(1u64.into()));
    file_obj.insert("GroupID".into(), Value::Integer(501i64.into()));
    file_obj.insert("LastStatusChange".into(), Value::Integer(mtime.into()));
    file_obj.insert("Birth".into(), Value::Integer(mtime.into()));
    file_obj.insert("Size".into(), Value::Integer(size.into()));
    file_obj.insert("Mode".into(), Value::Integer(0o100644u64.into()));
    file_obj.insert("UserID".into(), Value::Integer(501u64.into()));
    file_obj.insert("InodeNumber".into(), Value::Integer(42u64.into()));
    file_obj.insert("ProtectionClass".into(), Value::Integer(3u64.into()));

    let mut top = Dictionary::new();
    top.insert("root".into(), Value::Uid(Uid::new(1)));

    let mut root = Dictionary::new();
    root.insert("$top".into(), Value::Dictionary(top));
    root.insert(
        "$objects".into(),
        Value::Array(vec![Value::String("$null".into()), Value::Dictionary(file_obj)]),
    );

    let mut buf = Vec::new();
    Value::Dictionary(root).to_writer_binary(&mut buf).unwrap();
    buf
}

fn create_addressbook_db(path: &Path) -> Vec<u8> {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "
        CREATE TABLE ABPerson (
            ROWID INTEGER PRIMARY KEY,
            First TEXT, Middle TEXT, Last TEXT,
            Organization TEXT, Nickname TEXT, Note TEXT
        );
        CREATE TABLE ABMultiValueLabel (ROWID INTEGER PRIMARY KEY, value TEXT);
        CREATE TABLE ABMultiValue (
            UID INTEGER PRIMARY KEY,
            record_id INTEGER,
            property INTEGER,
            label INTEGER,
            value TEXT
        );
        INSERT INTO ABMultiValueLabel VALUES (1, '_$!<Mobile>!$_'), (2, '_$!<Home>!$_');
        INSERT INTO ABPerson VALUES (1, 'Ada', '', 'Lovelace', 'Analytical Engine', 'ada', 'Deterministic contact');
        INSERT INTO ABMultiValue VALUES (1, 1, 3, 1, '+15551234567');
        INSERT INTO ABMultiValue VALUES (2, 1, 4, 2, 'ada@example.org');
        ",
    )
    .unwrap();
    drop(conn);
    fs::read(path).unwrap()
}

fn create_calendar_db(path: &Path) -> Vec<u8> {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "
        CREATE TABLE Calendar (ROWID INTEGER PRIMARY KEY, title TEXT);
        CREATE TABLE CalendarItem (
            ROWID INTEGER PRIMARY KEY,
            UUID TEXT,
            summary TEXT,
            description TEXT,
            location TEXT,
            start_date REAL,
            end_date REAL,
            all_day INTEGER,
            calendar_id INTEGER
        );
        INSERT INTO Calendar VALUES (1, 'Personal');
        INSERT INTO CalendarItem VALUES (
            1, 'EVT-UUID-001', 'Pixel Migration', 'Transfer from iPhone', 'Home Desk',
            788918400.0, 788922000.0, 0, 1
        );
        ",
    )
    .unwrap();
    drop(conn);
    fs::read(path).unwrap()
}

fn create_sms_db(path: &Path) -> Vec<u8> {
    let conn = Connection::open(path).unwrap();
    // Schema compatible with `imessage-database` 5.x `Capabilities::determine` and `Message::stream_rows`.
    conn.execute_batch(
        "
        CREATE TABLE handle (
            ROWID INTEGER PRIMARY KEY,
            id TEXT NOT NULL,
            person_centric_id TEXT
        );
        CREATE TABLE chat (
            ROWID INTEGER PRIMARY KEY,
            guid TEXT,
            chat_identifier TEXT,
            service_name TEXT,
            display_name TEXT
        );
        CREATE TABLE message (
            ROWID INTEGER PRIMARY KEY,
            guid TEXT NOT NULL,
            text TEXT,
            service TEXT,
            handle_id INTEGER,
            destination_caller_id TEXT,
            subject TEXT,
            date INTEGER,
            date_read INTEGER,
            date_delivered INTEGER,
            is_from_me INTEGER,
            is_read INTEGER,
            item_type INTEGER,
            other_handle INTEGER,
            share_status INTEGER,
            share_direction INTEGER,
            group_title TEXT,
            group_action_type INTEGER,
            associated_message_guid TEXT,
            associated_message_type INTEGER,
            balloon_bundle_id TEXT,
            expressive_send_style_id TEXT,
            thread_originator_guid TEXT,
            thread_originator_part TEXT,
            date_edited INTEGER,
            associated_message_emoji TEXT,
            attributedBody BLOB
        );
        CREATE TABLE chat_message_join (
            chat_id INTEGER,
            message_id INTEGER
        );
        CREATE TABLE chat_handle_join (
            chat_id INTEGER,
            handle_id INTEGER
        );
        CREATE TABLE attachment (
            ROWID INTEGER PRIMARY KEY,
            guid TEXT,
            filename TEXT,
            uti TEXT,
            mime_type TEXT,
            transfer_name TEXT,
            total_bytes INTEGER,
            is_sticker INTEGER,
            hide_attachment INTEGER,
            emoji_image_short_description TEXT
        );
        CREATE TABLE message_attachment_join (
            message_id INTEGER,
            attachment_id INTEGER
        );

        INSERT INTO handle VALUES (1, '+15551234567', NULL);
        INSERT INTO chat VALUES (1, 'iMessage;-;+15551234567', '+15551234567', 'iMessage', '');
        INSERT INTO chat_handle_join VALUES (1, 1);

        -- Plain text SMS/iMessage (CoreData nanoseconds since 2001-01-01)
        INSERT INTO message (
            ROWID, guid, text, service, handle_id, date, date_read, date_delivered,
            is_from_me, is_read, item_type, share_status, group_action_type, date_edited
        ) VALUES (
            1, 'msg-guid-1', 'Hello GrapheneOS!', 'SMS', 1, 788918400000000000, 0, 0,
            0, 1, 0, 0, 0, 0
        );
        INSERT INTO chat_message_join VALUES (1, 1);

        -- Outgoing MMS with JPEG attachment
        INSERT INTO message (
            ROWID, guid, text, service, handle_id, date, date_read, date_delivered,
            is_from_me, is_read, item_type, share_status, group_action_type, date_edited
        ) VALUES (
            2, 'msg-guid-2', 'Photo attached', 'iMessage', 1, 788918460000000000, 0, 0,
            1, 1, 0, 0, 0, 0
        );
        INSERT INTO chat_message_join VALUES (1, 2);
        INSERT INTO attachment VALUES (
            1, 'att-guid-1', '~/Library/SMS/Attachments/ab/01/hello.jpg',
            'public.jpeg', 'image/jpeg', 'hello.jpg', 24, 0, 0, NULL
        );
        INSERT INTO message_attachment_join VALUES (2, 1);
        ",
    )
    .unwrap();
    drop(conn);
    fs::read(path).unwrap()
}

fn create_call_history_db(path: &Path) -> Vec<u8> {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "
        CREATE TABLE ZCALLRECORD (
            ZUNIQUE_ID TEXT,
            ZADDRESS TEXT,
            ZDATE REAL,
            ZDURATION REAL,
            ZORIGINATED INTEGER,
            ZANSWERED INTEGER
        );
        INSERT INTO ZCALLRECORD VALUES ('call-1', '+15551234567', 788918500.0, 95.0, 1, 1);
        INSERT INTO ZCALLRECORD VALUES ('call-2', '+15559876543', 788919000.0, 0.0, 0, 0);
        ",
    )
    .unwrap();
    drop(conn);
    fs::read(path).unwrap()
}

#[test]
fn deterministic_extract_and_bundle_verification() {
    let tmp = TempDir::new().unwrap();
    let backup_dir = build_synthetic_ios_backup(tmp.path());

    let mut policy = TransferPolicy::default();
    policy.source.require_encrypted = false;

    let out_a = tmp.path().join("bundle-a");
    let out_b = tmp.path().join("bundle-b");

    let manifest_a = extract_ios_backup_to_bundle(
        &backup_dir,
        &Authentication::None,
        &policy,
        "ios_local_backup",
        &BTreeMap::new(),
        &out_a,
    )
    .unwrap();
    let manifest_b = extract_ios_backup_to_bundle(
        &backup_dir,
        &Authentication::None,
        &policy,
        "ios_local_backup",
        &BTreeMap::new(),
        &out_b,
    )
    .unwrap();

    // Byte-for-byte determinism across repeated extractions.
    assert_eq!(manifest_a.bundle_digest, manifest_b.bundle_digest);
    assert_eq!(
        fs::read(out_a.join("manifest.json")).unwrap(),
        fs::read(out_b.join("manifest.json")).unwrap()
    );
    for rel in [
        "contacts/contacts.vcf",
        "calendars/calendars.ics",
        "messages/messages.ndjson",
        "messages/messages-sms-ie-v2.zip",
        "calls/calls.json",
        "apps/obtainium.json",
        "apps/android-apps-snippet.ncl",
    ] {
        assert_eq!(
            fs::read(out_a.join(rel)).unwrap(),
            fs::read(out_b.join(rel)).unwrap(),
            "mismatch in {rel}"
        );
    }

    // Verify native sms-ie v2 ZIP structure: Entry #1 is messages.ndjson, followed by data/p000001_hello.jpg.
    let zip_bytes = fs::read(out_a.join("messages/messages-sms-ie-v2.zip")).unwrap();
    assert!(zip_bytes.starts_with(b"PK\x03\x04"));
    let first_name_len = u16::from_le_bytes([zip_bytes[26], zip_bytes[27]]) as usize;
    assert_eq!(&zip_bytes[30..30 + first_name_len], b"messages.ndjson");
    assert!(
        zip_bytes
            .windows(b"data/p000001_hello.jpg".len())
            .any(|w| w == b"data/p000001_hello.jpg"),
        "expected unique MMS part entry in sms-ie v2 ZIP"
    );

    // Check extracted counts and content.
    assert_eq!(manifest_a.counts.media_files, 1);
    assert_eq!(manifest_a.counts.voice_memo_files, 1);
    assert_eq!(manifest_a.counts.contacts, 1);
    assert_eq!(manifest_a.counts.calendar_events, 1);
    assert_eq!(manifest_a.counts.messages, 2);
    assert_eq!(manifest_a.counts.message_attachments, 1);
    assert_eq!(manifest_a.counts.call_records, 2);
    assert_eq!(manifest_a.counts.ios_apps, 4);
    assert_eq!(manifest_a.counts.mapped_android_apps, 3);
    assert_eq!(manifest_a.counts.unmapped_apps, 1);

    let vcf = fs::read_to_string(out_a.join("contacts/contacts.vcf")).unwrap();
    assert!(vcf.contains("FN:Ada Lovelace"));
    assert!(vcf.contains("UID:urn:onix:ios-contact:"));
    assert!(vcf.contains("+15551234567"));

    let ics = fs::read_to_string(out_a.join("calendars/calendars.ics")).unwrap();
    assert!(ics.contains("UID:EVT-UUID-001"));
    assert!(ics.contains("SUMMARY:Pixel Migration"));

    let ndjson = fs::read_to_string(out_a.join("messages/messages.ndjson")).unwrap();
    let msg_lines: Vec<serde_json::Value> = ndjson
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(msg_lines.len(), 2);
    assert_eq!(msg_lines[0]["body"], "Hello GrapheneOS!");
    assert_eq!(msg_lines[0]["type"], "1");
    assert_eq!(msg_lines[1]["msg_box"], "2");
    assert!(msg_lines[1]["__parts"].as_array().unwrap().len() == 2);

    // Bundle self-verification passes, then fails closed when tampered.
    let verified = load_and_verify_bundle(&out_a).unwrap();
    assert_eq!(verified.bundle_digest, manifest_a.bundle_digest);

    fs::write(out_a.join("media/DCIM/100APPLE/IMG_0001.HEIC"), b"tampered").unwrap();
    assert!(load_and_verify_bundle(&out_a).is_err());
}

#[test]
fn planner_idempotency_collisions_and_mobile_nixos_portability() {
    let tmp = TempDir::new().unwrap();
    let backup_dir = build_synthetic_ios_backup(tmp.path());
    let mut policy = TransferPolicy::default();
    policy.source.require_encrypted = false;

    let bundle_dir = tmp.path().join("bundle");
    let manifest = extract_ios_backup_to_bundle(
        &backup_dir,
        &Authentication::None,
        &policy,
        "ios_local_backup",
        &BTreeMap::new(),
        &bundle_dir,
    )
    .unwrap();

    // 1. Empty GrapheneOS target: plans pushes for every file.
    let mut obs = TargetObservations {
        schema: "onix-transfer-target-observations-v1".into(),
        target_kind: TargetKind::GrapheneosAdb,
        machine_name: "pixel-graphene".into(),
        online: true,
        serial_or_host: Some("PIXEL-SERIAL-1".into()),
        model: Some("Pixel 9".into()),
        os_fingerprint: Some("google/tokay/tokay:15/grapheneos".into()),
        api_level: Some(35),
        android_user_id: Some(0),
        free_bytes: Some(10 * 1024 * 1024 * 1024),
        installed_packages: BTreeSet::from(["com.github.tmo1.sms_ie".to_string()]),
        existing_sha256: BTreeMap::new(),
        warnings: vec![],
        blockers: vec![],
    };

    let plan1 = build_transfer_plan(&manifest, &policy, &obs);
    assert!(plan1.blockers.is_empty());
    assert_eq!(plan1.push_count, manifest.files.len());
    assert_eq!(plan1.skip_identical_count, 0);

    // 2. Mark all target paths with matching SHA-256 -> re-plan is 100% SkipIdentical no-op!
    for a in &plan1.actions {
        obs.existing_sha256
            .insert(a.target_path.clone(), a.expected_sha256.clone());
    }
    let plan2 = build_transfer_plan(&manifest, &policy, &obs);
    assert_eq!(plan2.push_count, 0);
    assert_eq!(plan2.skip_identical_count, manifest.files.len());
    let verify = verify_against_observations(&manifest, &policy, &obs);
    assert!(verify.verified);

    // 3. Collision with `Fail` policy blocks cleanly.
    let mut strict_policy = policy.clone();
    strict_policy.categories.media.collision_policy = CollisionPolicy::Fail;
    obs.existing_sha256.insert(
        "/sdcard/DCIM/iPhoneTransfer/DCIM/100APPLE/IMG_0001.HEIC".to_string(),
        "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
    );
    let plan_conflict = build_transfer_plan(&manifest, &strict_policy, &obs);
    assert_eq!(plan_conflict.conflict_count, 1);
    assert!(!plan_conflict.blockers.is_empty());
    assert!(
        plan_conflict
            .actions
            .iter()
            .any(|a| a.action == PlannedActionKind::ConflictFail)
    );

    // 4. Same bundle planned for future Mobile NixOS SSH target maps cleanly to XDG paths.
    let mut nix_policy = policy.clone();
    nix_policy.target.kind = TargetKind::MobileNixosSsh;
    nix_policy.target.machine_name = "pixel-nixos".into();
    nix_policy.target.ssh_host = Some("user@pixel-nixos.local".into());
    let nix_obs = TargetObservations {
        schema: "onix-transfer-target-observations-v1".into(),
        target_kind: TargetKind::MobileNixosSsh,
        machine_name: "pixel-nixos".into(),
        online: true,
        serial_or_host: Some("user@pixel-nixos.local".into()),
        model: None,
        os_fingerprint: Some("Linux 6.12 aarch64".into()),
        api_level: None,
        android_user_id: None,
        free_bytes: Some(20 * 1024 * 1024 * 1024),
        installed_packages: BTreeSet::new(),
        existing_sha256: BTreeMap::new(),
        warnings: vec![],
        blockers: vec![],
    };
    let nix_plan = build_transfer_plan(&manifest, &nix_policy, &nix_obs);
    assert!(nix_plan.blockers.is_empty());
    assert!(
        nix_plan
            .actions
            .iter()
            .any(|a| a.target_path == "Pictures/iPhoneTransfer/DCIM/100APPLE/IMG_0001.HEIC")
    );
}

#[test]
fn cli_end_to_end_apply_verify_and_redacted_ledger_with_mock_adb() {
    let tmp = TempDir::new().unwrap();
    let backup_dir = build_synthetic_ios_backup(tmp.path());
    let bundle_dir = tmp.path().join("bundle");
    let fake_device_root = tmp.path().join("fake-pixel-fs");
    let mock_bin = tmp.path().join("mock-bin");
    let ledger_root = tmp.path().join("ledger");
    fs::create_dir_all(&fake_device_root).unwrap();
    fs::create_dir_all(&mock_bin).unwrap();

    // Locate bash dynamically so tests work inside Nix sandboxes without /usr/bin/env.
    let bash_path = which_bin("bash").unwrap_or_else(|| "/bin/sh".to_string());
    let mock_adb_script = format!(
        r#"#!{bash_path}
set -euo pipefail
ROOT="{fake_root}"
if [[ "${{1:-}}" == "-s" ]]; then
  shift 2
fi
cmd="${{1:-}}"
shift || true
case "$cmd" in
  devices)
    printf 'List of devices attached\nMOCKPIXEL01\tdevice\n'
    ;;
  push)
    src="$1"
    dst="$2"
    full="$ROOT$dst"
    mkdir -p "$(dirname "$full")"
    cp "$src" "$full"
    ;;
  shell)
    script="$*"
    case "$script" in
      "getprop ro.product.model") echo "Pixel 9" ;;
      "getprop ro.build.fingerprint") echo "google/tokay/tokay:15/grapheneos" ;;
      "getprop ro.build.version.sdk") echo "35" ;;
      "df -k /sdcard")
        printf 'Filesystem 1K-blocks Used Available Use%% Mounted on\n/dev/fuse 100000000 10000000 90000000 10%% /sdcard\n'
        ;;
      "pm list packages --user 0")
        echo "package:com.github.tmo1.sms_ie"
        ;;
      mkdir\ -p\ *)
        dir="${{script#mkdir -p }}"
        dir="${{dir#\'}}"
        dir="${{dir%\'}}"
        mkdir -p "$ROOT$dir"
        ;;
      content\ call\ *)
        echo "Result: Bundle[]"
        ;;
      if\ \[\ -d\ *)
        # Extract single-quoted root path
        raw=$(printf '%s' "$script" | sed -n "s/^if \[ -d '\([^']*\)' \].*/\1/p")
        if [[ -d "$ROOT$raw" ]]; then
          while IFS= read -r f; do
            h=$(sha256sum "$f" | awk '{{print $1}}')
            rel="${{f#$ROOT}}"
            printf '%s  %s\n' "$h" "$rel"
          done < <(find "$ROOT$raw" -type f | sort)
        fi
        ;;
      *)
        exit 0
        ;;
    esac
    ;;
  *)
    exit 1
    ;;
esac
"#,
        fake_root = fake_device_root.display()
    );
    let adb_path = mock_bin.join("adb");
    fs::write(&adb_path, mock_adb_script).unwrap();
    fs::set_permissions(&adb_path, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", mock_bin.display());
    let bin = env!("CARGO_BIN_EXE_onix-transfer");

    // 1. CLI extract
    let out = Command::new(bin)
        .env("PATH", &test_path)
        .args([
            "extract",
            "--backup-dir",
            backup_dir.to_str().unwrap(),
            "--allow-unencrypted",
            "--out",
            bundle_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "extract failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. CLI apply (first run pushes all files and writes redacted operation ledger)
    let out_apply1 = Command::new(bin)
        .env("PATH", &test_path)
        .args([
            "apply",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--operation-root",
            ledger_root.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_apply1.status.success(),
        "apply #1 failed: {}",
        String::from_utf8_lossy(&out_apply1.stderr)
    );
    let apply1_json: serde_json::Value = serde_json::from_slice(&out_apply1.stdout).unwrap();
    assert!(apply1_json["result"]["verified"].as_bool().unwrap());
    assert!(apply1_json["result"]["files_pushed"].as_u64().unwrap() > 0);
    assert_eq!(apply1_json["result"]["files_skipped_identical"], 0);

    // 3. CLI apply second run is 100% idempotent (0 pushed, all skipped_identical!)
    let out_apply2 = Command::new(bin)
        .env("PATH", &test_path)
        .args([
            "apply",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--operation-root",
            ledger_root.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_apply2.status.success(),
        "apply #2 failed: {}",
        String::from_utf8_lossy(&out_apply2.stderr)
    );
    let apply2_json: serde_json::Value = serde_json::from_slice(&out_apply2.stdout).unwrap();
    assert_eq!(apply2_json["result"]["files_pushed"], 0);
    assert!(
        apply2_json["result"]["files_skipped_identical"]
            .as_u64()
            .unwrap()
            > 0
    );

    // 4. CLI verify passes read-only check (both --bundle and standalone --manifest!).
    let out_verify = Command::new(bin)
        .env("PATH", &test_path)
        .args([
            "verify",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_verify.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&out_verify.stderr)
    );

    let standalone_manifest = tmp.path().join("standalone-manifest.json");
    fs::copy(bundle_dir.join("manifest.json"), &standalone_manifest).unwrap();
    let out_verify_manifest = Command::new(bin)
        .env("PATH", &test_path)
        .args([
            "verify",
            "--manifest",
            standalone_manifest.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_verify_manifest.status.success(),
        "verify --manifest failed: {}",
        String::from_utf8_lossy(&out_verify_manifest.stderr)
    );

    // 4b. Archive dry-run succeeds cleanly against the bundle.
    let out_archive = Command::new(bin)
        .env("PATH", &test_path)
        .args([
            "archive",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--remote",
            "gdrive-vault:archives/test-run",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_archive.status.success(),
        "archive --dry-run failed: {}",
        String::from_utf8_lossy(&out_archive.stderr)
    );

    // 4c. MediaStore ID parser & iCalendar parser unit checks.
    assert_eq!(
        onix_transfer::cmd::import_assist::parse_mediastore_id(
            "Row: 0 _id=1823, _data=/storage/emulated/0/Download/onix-transfer/contacts/contacts.vcf"
        ),
        Some(1823)
    );
    let ics_raw = fs::read_to_string(bundle_dir.join("calendars/calendars.ics")).unwrap();
    let parsed_events = onix_transfer::cmd::import_device::parse_icalendar_events(&ics_raw);
    assert_eq!(parsed_events.len(), 1);
    assert_eq!(parsed_events[0].uid, "EVT-UUID-001");
    assert_eq!(parsed_events[0].summary, "Pixel Migration");

    // 5. Inspect ledger files: must exist, have terminal.json, and contain ZERO PII!
    let ledger_dir = PathBuf::from(apply1_json["ledger_dir"].as_str().unwrap());
    assert!(ledger_dir.join("request.json").is_file());
    assert!(ledger_dir.join("result.json").is_file());
    assert!(ledger_dir.join("terminal.json").is_file());
    for entry in [
        ledger_dir.join("request.json"),
        ledger_dir.join("result.json"),
        ledger_dir.join("terminal.json"),
        ledger_dir.join("events/00000000000000000000.json"),
    ] {
        let content = fs::read_to_string(&entry).unwrap();
        assert!(!content.contains("Ada Lovelace"), "PII leaked in ledger");
        assert!(!content.contains("+15551234567"), "phone leaked in ledger");
        assert!(
            !content.contains("Hello GrapheneOS!"),
            "message body leaked in ledger"
        );
    }
}

#[test]
fn loads_example_nickel_policy_when_nickel_available() {
    if which_bin("nickel").is_none() {
        return;
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let policy_path = manifest_dir.join("examples/iphone-to-pixel-grapheneos.ncl");
    let policy = load_policy(Some(&policy_path)).unwrap();
    assert_eq!(policy.target.kind, TargetKind::GrapheneosAdb);
    assert_eq!(policy.target.machine_name, "pixel-graphene");
    assert!(policy.effective_app_mappings().contains_key("org.whispersystems.signal"));

    let apps_path = manifest_dir.join("examples/pixel-apps.ncl");
    let apps_manifest = onix_transfer::cmd::apps::load_app_manifest(&apps_path).unwrap();
    assert_eq!(apps_manifest.abi, "arm64-v8a");
    assert!(apps_manifest.apps.contains_key("org.thoughtcrime.securesms"));
    assert!(apps_manifest.apps.len() >= 25);
}

#[test]
fn apps_snapshot_and_idempotent_offline_apply_with_sha256_verification() {
    let tmp = TempDir::new().unwrap();
    let mock_bin = tmp.path().join("mock-bin");
    let cache_dir = tmp.path().join("apk-cache");
    let installed_db = tmp.path().join("installed.txt");
    fs::create_dir_all(&mock_bin).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(&installed_db, "com.already.present:100\n").unwrap();

    // Build a valid minimal ZIP/APK payload in the content-addressed cache.
    let mut apk_bytes = Vec::new();
    {
        let mut zw = onix_transfer::zip64::DeterministicZipWriter::new(&mut apk_bytes);
        zw.add_bytes("AndroidManifest.xml", b"fake-android-manifest")
            .unwrap();
        zw.finish().unwrap();
    }
    let (_, apk_sha) = onix_transfer::bundle::hash_bytes(&apk_bytes);
    let cache_rel = format!("{}/{apk_sha}.apk", &apk_sha[..2]);
    let cache_file = cache_dir.join(&cache_rel);
    fs::create_dir_all(cache_file.parent().unwrap()).unwrap();
    fs::write(&cache_file, &apk_bytes).unwrap();

    let lock = onix_transfer::cmd::apps::AppLockfile {
        schema: onix_transfer::cmd::apps::APPS_LOCK_SCHEMA_V1.into(),
        machine_name: "mock-pixel".into(),
        target_user_id: 0,
        abi: "arm64-v8a".into(),
        apps: BTreeMap::from([
            (
                "com.already.present".into(),
                onix_transfer::cmd::apps::LockedApp {
                    package_id: "com.already.present".into(),
                    name: "Already Present".into(),
                    source_kind: onix_transfer::cmd::apps::AppSourceKind::Fdroid,
                    version: Some("1.0".into()),
                    version_code: Some(100),
                    signer_sha256: None,
                    obtainium_url: None,
                    artifacts: vec![onix_transfer::cmd::apps::LockedApkArtifact {
                        filename: "present.apk".into(),
                        url: None,
                        sha256: apk_sha.clone(),
                        size_bytes: apk_bytes.len() as u64,
                        cache_relpath: cache_rel.clone(),
                    }],
                    note: String::new(),
                },
            ),
            (
                "org.example.newapp".into(),
                onix_transfer::cmd::apps::LockedApp {
                    package_id: "org.example.newapp".into(),
                    name: "New App".into(),
                    source_kind: onix_transfer::cmd::apps::AppSourceKind::GithubRelease,
                    version: Some("2.0".into()),
                    version_code: Some(200),
                    signer_sha256: None,
                    obtainium_url: None,
                    artifacts: vec![onix_transfer::cmd::apps::LockedApkArtifact {
                        filename: "newapp.apk".into(),
                        url: None,
                        sha256: apk_sha.clone(),
                        size_bytes: apk_bytes.len() as u64,
                        cache_relpath: cache_rel.clone(),
                    }],
                    note: String::new(),
                },
            ),
            (
                "com.bank.playonly".into(),
                onix_transfer::cmd::apps::LockedApp {
                    package_id: "com.bank.playonly".into(),
                    name: "Play Only Bank".into(),
                    source_kind: onix_transfer::cmd::apps::AppSourceKind::PlayStore,
                    version: None,
                    version_code: None,
                    signer_sha256: None,
                    obtainium_url: None,
                    artifacts: vec![],
                    note: String::new(),
                },
            ),
        ]),
    };
    let lock_path = tmp.path().join("apps.lock.json");
    fs::write(&lock_path, serde_json::to_vec_pretty(&lock).unwrap()).unwrap();

    let bash_path = which_bin("bash").unwrap_or_else(|| "/bin/sh".to_string());
    let mock_adb = format!(
        r#"#!{bash_path}
set -euo pipefail
DB="{db}"
if [[ "${{1:-}}" == "-s" ]]; then shift 2; fi
cmd="${{1:-}}"
shift || true
case "$cmd" in
  install-multiple)
    echo "org.example.newapp:200" >> "$DB"
    echo "Success"
    ;;
  shell)
    script="$*"
    case "$script" in
      "getprop ro.product.model") echo "Pixel 9 Pro Fold" ;;
      "getprop ro.build.fingerprint") echo "google/comet/comet:16/grapheneos" ;;
      pm\ list\ packages*)
        awk -F: '{{print "package:" $1}}' "$DB" | sort -u
        ;;
      dumpsys\ package\ *)
        pkg="${{script#dumpsys package }}"
        vc=$(awk -F: -v p="$pkg" '$1==p {{print $2}}' "$DB" | tail -n1)
        echo "    versionCode=${{vc:-0}} minSdk=30 targetSdk=35"
        echo "    versionName=1.0"
        echo "    installerPackageName=com.android.shell"
        ;;
      pm\ path\ *)
        pkg="${{script#pm path }}"
        echo "package:/data/app/$pkg/base.apk"
        ;;
      *)
        exit 0
        ;;
    esac
    ;;
  *)
    exit 1
    ;;
esac
"#,
        db = installed_db.display()
    );
    let adb_path = mock_bin.join("adb");
    fs::write(&adb_path, mock_adb).unwrap();
    fs::set_permissions(&adb_path, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", mock_bin.display());
    let bin = env!("CARGO_BIN_EXE_onix-transfer");

    // 1. Snapshot works cleanly.
    let snap_out = Command::new(bin)
        .env("PATH", &test_path)
        .args(["apps", "snapshot", "--json"])
        .output()
        .unwrap();
    assert!(snap_out.status.success(), "{}", String::from_utf8_lossy(&snap_out.stderr));
    let snap_json: serde_json::Value = serde_json::from_slice(&snap_out.stdout).unwrap();
    assert_eq!(snap_json["package_count"], 1);
    assert_eq!(snap_json["packages"][0]["version_code"], 100);

    // 2. First offline apply installs `org.example.newapp`, skips `com.already.present`, flags `com.bank.playonly`.
    let apply1 = Command::new(bin)
        .env("PATH", &test_path)
        .args([
            "apps",
            "apply",
            "--lock",
            lock_path.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--offline",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(apply1.status.success(), "{}", String::from_utf8_lossy(&apply1.stderr));
    let a1: serde_json::Value = serde_json::from_slice(&apply1.stdout).unwrap();
    assert_eq!(a1["installed"], 1);
    assert_eq!(a1["skipped_identical"], 1);
    assert_eq!(a1["play_store_missing"], 1);

    // 3. Second offline apply is 100% idempotent (0 installed, 2 skipped_identical).
    let apply2 = Command::new(bin)
        .env("PATH", &test_path)
        .args([
            "apps",
            "apply",
            "--lock",
            lock_path.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--offline",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(apply2.status.success(), "{}", String::from_utf8_lossy(&apply2.stderr));
    let a2: serde_json::Value = serde_json::from_slice(&apply2.stdout).unwrap();
    assert_eq!(a2["installed"], 0);
    assert_eq!(a2["skipped_identical"], 2);

    // 4. Tampered cached APK fails closed on `--force` due to SHA-256 mismatch!
    let mut bad_zip = Vec::new();
    {
        let mut zw = onix_transfer::zip64::DeterministicZipWriter::new(&mut bad_zip);
        zw.add_bytes("AndroidManifest.xml", b"TAMPERED-MANIFEST")
            .unwrap();
        zw.finish().unwrap();
    }
    fs::write(&cache_file, &bad_zip).unwrap();
    let tamper = Command::new(bin)
        .env("PATH", &test_path)
        .args([
            "apps",
            "apply",
            "--lock",
            lock_path.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--offline",
            "--force",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!tamper.status.success(), "tampered APK must fail closed");
}

#[test]
fn rejects_unsafe_relative_paths() {
    assert!(sanitize_relative_path("../etc/passwd").is_err());
    assert!(sanitize_relative_path("/etc/passwd").is_err());
    assert!(sanitize_relative_path("a/\0b").is_err());
    assert_eq!(
        sanitize_relative_path("DCIM/100APPLE/IMG_0001.HEIC").unwrap(),
        "DCIM/100APPLE/IMG_0001.HEIC"
    );
}

fn which_bin(name: &str) -> Option<String> {
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand.to_string_lossy().to_string());
        }
    }
    None
}
