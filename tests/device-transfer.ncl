# SPDX-License-Identifier: Apache-2.0
# Pure Nickel contract tests for onix-device-transfer.
# Run: nickel eval tests/device-transfer.ncl >/dev/null
let dt = import "../lib/device-transfer.ncl" in
let apps_lib = import "../lib/apps.ncl" in
let example = import "../examples/iphone-to-pixel-grapheneos.ncl" in
let pixel_apps = import "../examples/pixel-apps.ncl" in

let _mobile_nixos_policy =
  ({
    source = {
      kind = 'ios_local_backup,
      require_encrypted = true,
    },
    target = {
      kind = 'mobile_nixos_ssh,
      machine_name = "pixel-nixos",
      ssh_host = "user@pixel-nixos.local",
    },
  }) | dt.TransferPolicy
in

let _override_check =
  ({
    target = {
      android_user_id = 10,
    },
    categories = {
      messages = {
        tapback_mode = 'omit,
      },
    },
  }) | dt.TransferPolicyOverride
in

let _projected_apps = dt.to_android_apps example in
let _obtainium_export = apps_lib.to_obtainium_apps pixel_apps in

{
  test_example_schema | std.test.Assert = example.schema == 'onix_device_transfer_policy_v1,
  test_example_target | std.test.Assert = example.target.kind == 'grapheneos_adb && example.target.android_user_id == 0,
  test_mobile_nixos_target | std.test.Assert = _mobile_nixos_policy.target.kind == 'mobile_nixos_ssh,
  test_override_user_id | std.test.Assert = _override_check.target.android_user_id == 10,
  test_projected_signal | std.test.Assert =
    std.record.has_field "org.thoughtcrime.securesms" _projected_apps
    && _projected_apps."org.thoughtcrime.securesms".name == "Signal",
  test_projected_bitwarden | std.test.Assert =
    std.record.has_field "com.x8bit.bitwarden" _projected_apps
    && _projected_apps."com.x8bit.bitwarden".name == "Bitwarden",
  test_required_non_claims | std.test.Assert =
    std.array.length example.non_claims == std.array.length dt.RequiredNonClaims,
  test_pixel_apps_schema | std.test.Assert = pixel_apps.schema == 'onix_android_apps_v1,
  test_pixel_apps_obtainium_count | std.test.Assert = std.array.length _obtainium_export.apps >= 25,
}
