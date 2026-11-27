# SPDX-License-Identifier: Apache-2.0
# Example deterministic transfer policy: iPhone (USB encrypted backup) -> Pixel on GrapheneOS.
let dt = import "../lib/device-transfer.ncl" in

({
  source = {
    kind = 'ios_usb_backup,
    require_encrypted = true,
    include_afc_media = false,
  },

  target = {
    kind = 'grapheneos_adb,
    machine_name = "pixel-graphene",
    android_user_id = 0,
    staging_subdir = "onix-transfer",
  },

  categories = {
    media = {
      mode = 'lossless,
      collision_policy = 'skip_identical,
    },
    voice_memos = {
      mode = 'lossless,
      collision_policy = 'skip_identical,
    },
    contacts = {
      mode = 'lossless,
      collision_policy = 'upsert_by_uid,
    },
    calendars = {
      mode = 'lossless,
      collision_policy = 'upsert_by_uid,
    },
    messages = {
      mode = 'lossless,
      collision_policy = 'upsert_by_uid,
      include_attachments = true,
      tapback_mode = 'annotate_text,
    },
    calls = {
      mode = 'lossless,
      collision_policy = 'upsert_by_uid,
    },
    apps = {
      mode = 'lossless,
      collision_policy = 'upsert_by_uid,
    },
  },

  include_default_app_mappings = true,

  app_mappings = {
    "org.whispersystems.signal" = {
      display_name = "Signal",
      android = {
        package_id = "org.thoughtcrime.securesms",
        name = "Signal",
        url = "https://updates.signal.org/android/latest.json",
      },
      nixos_package = "signal-desktop",
      migration_note = "Use Signal's in-app cross-platform transfer or encrypted backup for chat history.",
    },
    "com.bitwarden.mobile" = {
      display_name = "Bitwarden",
      android = {
        package_id = "com.x8bit.bitwarden",
        name = "Bitwarden",
        url = "https://github.com/bitwarden/android",
      },
      nixos_package = "bitwarden-desktop",
      migration_note = "Sign in to your Bitwarden vault after installing.",
    },
  },
}) | dt.TransferPolicy
