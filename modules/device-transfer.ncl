# SPDX-License-Identifier: Apache-2.0
# OnixOS-compatible service module for declarative device-transfer intent.
#
# Can be imported by an OnixOS flake consumer to:
#   1. Validate a deterministic iPhone -> GrapheneOS / Mobile NixOS policy
#   2. Project mapped apps into `output.android.apps` (Obtainium) on Android targets
#   3. Export the validated transfer policy under `output.exports.transfer_policy`
let dt = import "../lib/device-transfer.ncl" in

fun onix =>
  {
    interface = {
      manifest = {
        name = "onix-device-transfer/device-transfer",
        description = "Declarative iPhone to GrapheneOS / Mobile NixOS transfer policy and Obtainium app projection.",
        categories = ["mobile", "android", "migration"],
      },
      portability = {
        status = 'mixed,
        platform_leaves = [
          {
            namespace = "android",
            targets = ["android"],
            rationale = "projects mapped Obtainium apps into output.android.apps for GrapheneOS targets",
          },
        ],
      },
      roles.target = {
        policy
          | doc "Validated deterministic device-transfer policy."
          | dt.TransferPolicy,
        emit_android_apps
          | doc "When true and target.kind == 'grapheneos_adb, project app_mappings into output.android.apps."
          | Bool
          | priority -5
          = true,
      },
    },

    impl = fun args =>
      let cfg = args.settings in
      let base = {
        output.exports = {
          transfer_policy = cfg.policy,
        },
      }
      in
      if cfg.emit_android_apps && cfg.policy.target.kind == 'grapheneos_adb then
        base & {
          output.android = {
            apps = dt.to_android_apps cfg.policy,
          },
        }
      else
        base,
  }
