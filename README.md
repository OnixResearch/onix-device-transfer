# onix-device-transfer

Deterministic, content-addressed **iPhone → Pixel (GrapheneOS today, Mobile NixOS / OnixOS tomorrow)** transfer companion flake for OnixOS.

## Architecture

Instead of opaque phone-to-phone cable wizards, `onix-transfer` runs a **3-stage, verifiable pipeline** centered on a target-neutral, content-addressed Personal State Bundle (`onix-transfer-bundle-v1`):

```text
iPhone (USB via pure-Rust `idevice` or local backup)
  └─[1. extract]─▶ Decrypt (`crabapple`) & normalize (`imessage-database`, `rusqlite`)
                   into sorted, BLAKE3 + SHA-256 `onix-transfer-bundle-v1`
  └─[2. plan]────▶ Pure deterministic diff against target observations
                   (`grapheneos_adb` today, `mobile_nixos_ssh` / `onixos_target` later)
  └─[3. apply]───▶ Idempotent push + on-device SHA-256 verify + redacted Operation Ledger receipt
```

### What gets transferred deterministically

| Category | iOS Source | Bundle Format | GrapheneOS Target (`adb`) | Future Mobile NixOS Target (`ssh`) |
|---|---|---|---|---|
| **Photos / Videos** | `CameraRollDomain` / `MediaDomain` `Media/DCIM/` | Lossless originals (`media/...`) + preserved mtimes | `/sdcard/DCIM/iPhoneTransfer/...` + MediaStore scan | `~/Pictures/iPhoneTransfer/...` |
| **Voice Memos** | `MediaDomain` `Media/Recordings/` | Lossless audio (`voice_memos/...`) | `/sdcard/Recordings/iPhoneTransfer/...` | `~/Music/VoiceMemos/...` |
| **Contacts** | `AddressBook.sqlitedb` | Sorted **vCard 4.0** (`contacts.vcf` with deterministic `UID`) + `contacts.json` | `/sdcard/Download/onix-transfer/contacts/` (Contacts app or DAVx⁵ + Radicale) | `~/.local/share/onix-transfer/contacts/` |
| **Calendars** | `Calendar.sqlitedb` | Sorted **RFC 5545 iCalendar 2.0** (`calendars.ics`, preserved `UID`) | `/sdcard/Download/onix-transfer/calendars/` | `~/.local/share/onix-transfer/calendars/` |
| **SMS / MMS / iMessage** | `Library/SMS/sms.db` + `Attachments/` | Sorted **`sms-ie` NDJSON** (`messages.ndjson`) + attachments | `/sdcard/Download/onix-transfer/messages/` → import via [`tmo1/sms-ie`](https://github.com/tmo1/sms-ie) | `~/.local/share/onix-transfer/messages/` |
| **Call History** | `CallHistory.storedata` | Sorted **`sms-ie` JSON** (`calls.json`) | `/sdcard/Download/onix-transfer/calls/` → import via `sms-ie` | `~/.local/share/onix-transfer/calls/` |
| **App Inventory** | `Manifest.plist` + `installation_proxy` | `obtainium.json`, `android-apps-snippet.ncl`, `nixos-packages.json`, `unmapped_apps.json` | Import into Obtainium or OnixOS `modules/android-apps.ncl` | Add to Mobile NixOS / OnixOS packages |

### Explicit Non-Claims (Hard OS Boundaries)

Every policy and bundle manifest carries required boundary non-claims:
- `icloud_uncached_originals_not_fetched` — enable *Download and Keep Originals* on iPhone before extraction.
- `apple_keychain_and_passkeys_not_extracted` — export passwords explicitly to Bitwarden/KeePass.
- `esim_and_carrier_profiles_not_transferred` — re-provision with your carrier.
- `third_party_encrypted_app_sandboxes_not_migrated` — use each app's own migration flow (e.g., Signal backup/transfer).
- `drm_protected_media_not_decrypted`.

---

## Quickstart

```bash
# 1. Read-only preflight (checks iPhone via usbmuxd + Pixel via adb)
nix run . -- preflight --policy examples/iphone-to-pixel-grapheneos.ncl

# 2. Extract iPhone into an immutable, content-addressed bundle
#    (Supply encrypted backup password via env var or --password-file; never in argv)
export ONIX_IOS_BACKUP_PASSWORD='...'
nix run . -- extract \
  --policy examples/iphone-to-pixel-grapheneos.ncl \
  --password-env ONIX_IOS_BACKUP_PASSWORD \
  --out ./bundles/iphone-2026

# Or extract from an already-pulled local backup directory:
nix run . -- extract \
  --policy examples/iphone-to-pixel-grapheneos.ncl \
  --backup-dir /path/to/MobileSync/Backup/<UDID> \
  --password-env ONIX_IOS_BACKUP_PASSWORD \
  --out ./bundles/iphone-2026

# 3. Preview deterministic transfer diff
nix run . -- plan \
  --policy examples/iphone-to-pixel-grapheneos.ncl \
  --bundle ./bundles/iphone-2026

# 4. Idempotently apply to Pixel (GrapheneOS) + on-device SHA-256 verify + ledger receipt
nix run . -- apply \
  --policy examples/iphone-to-pixel-grapheneos.ncl \
  --bundle ./bundles/iphone-2026

# 5. Re-verify anytime (read-only)
nix run . -- verify \
  --policy examples/iphone-to-pixel-grapheneos.ncl \
  --bundle ./bundles/iphone-2026
```

### GrapheneOS Prerequisite Reminder
1. **Disable iMessage & FaceTime** on the iPhone (`Settings > Messages`, `Settings > FaceTime`) before moving your SIM so Apple stops intercepting texts.
2. On GrapheneOS, install **Obtainium** and **SMS Import / Export** (`com.github.tmo1.sms_ie`) to import `messages.ndjson` and `calls.json`.
3. For repeatable CardDAV/CalDAV syncing over USB without cloud servers:
   ```bash
   adb reverse tcp:5232 tcp:5232
   # Run local Radicale on 127.0.0.1:5232 backed by contacts.vcf / calendars.ics and sync via DAVx5
   ```

## Licensing

- Rust CLI & library (`src/**`, `tests/integration.rs`): `GPL-3.0-or-later`
- Nickel contracts, modules, examples, and Nix flake (`lib/**`, `modules/**`, `examples/**`, `flake.nix`): `Apache-2.0`
