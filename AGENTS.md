# Agent Notes — onix-device-transfer

## Project
- Companion flake/repo for OnixOS providing deterministic, content-addressed iPhone → Pixel (GrapheneOS today, Mobile NixOS / OnixOS later) data migration.
- Pure-Rust CLI (`onix-transfer`) powered by:
  - `idevice` (`usbmuxd`, `afc`, `mobilebackup2`, `installation_proxy`, MIT, `ring` crypto backend)
  - `crabapple` (`0.4.8`, `GPL-3.0-or-later`, encrypted & unencrypted iOS backup decryption)
  - `imessage-database` (`5.0.1`, `GPL-3.0-or-later`, Apple `sms.db` + `attributedBody` + attachments parser)
  - `rusqlite = "0.41.1"` (pinned to match `crabapple` and `imessage-database` bundled SQLite)
- Nickel contracts in `lib/device-transfer.ncl` (`Apache-2.0`) follow OnixOS ADR 022 (closed records, companion `*Override` contracts, keyed collections, required `non_claims`).

## Verification commands
- Pure Nickel tests: `nickel eval tests/device-transfer.ncl >/dev/null`
- Policy export check: `nickel export examples/iphone-to-pixel-grapheneos.ncl --format json >/dev/null`
- Rust test suite (includes synthetic iOS backup extraction, determinism check, mock `adb` apply/verify, redacted ledger check): `cargo test`
- Full flake checks: `nix flake check`

## Key invariants
- `onix-transfer-bundle-v1` manifests and extracted files must be byte-for-byte deterministic across repeated runs on the same backup snapshot.
- Operation ledger receipts (`request.json`, `events/*.json`, `result.json`, `terminal.json`) MUST NEVER contain passphrases, contact PII, phone numbers, message bodies, or file contents.
- Relative paths inside bundles and remote target paths must be validated against traversal (`..`, absolute paths, NULs) and symlinks.
