# SPDX-License-Identifier: Apache-2.0
# Declarative contracts for deterministic mobile device transfers.
#
# Follows OnixOS ADR 022:
#   - Closed records with companion Override contracts
#   - Keyed records for unordered collections (categories, app_mappings)
#   - Explicit non-claims for OS security boundaries
#   - Zero secrets, passphrases, or executable commands in Nickel

let _NonEmptyString =
  std.contract.from_predicate (fun value =>
    std.is_string value && std.string.length (std.string.trim value) > 0
  )
in

let _NonNegInt =
  std.contract.from_predicate (fun value =>
    std.is_number value && value >= 0 && value % 1 == 0
  )
in

let _Url =
  std.contract.from_predicate (fun value =>
    std.is_string value
    && (std.string.is_match "^https?://[^[:space:]]+$" value)
  )
in

let _RelativePath =
  std.contract.from_predicate (fun value =>
    std.is_string value
    && std.string.length value > 0
    && !(std.string.is_match "^/" value)
    && !(std.string.is_match "(^|/)\\.\\.(/|$)" value)
  )
in

let _SourceKind = [| 'ios_usb_backup, 'ios_local_backup, 'grapheneos_adb_pull |] in
let _TargetKind = [| 'grapheneos_adb, 'mobile_nixos_ssh, 'onixos_target |] in
let _CategoryMode = [| 'lossless, 'skip |] in
let _CollisionPolicy = [| 'skip_identical, 'upsert_by_uid, 'fail |] in
let _TapbackMode = [| 'annotate_text, 'omit |] in

let _RequiredNonClaims = [
  "icloud_uncached_originals_not_fetched",
  "apple_keychain_and_passkeys_not_extracted",
  "esim_and_carrier_profiles_not_transferred",
  "third_party_encrypted_app_sandboxes_not_migrated",
  "drm_protected_media_not_decrypted",
]
in

let _SourceSpec = {
  kind
    | doc "Source extraction driver kind."
    | _SourceKind
    | default
    = 'ios_usb_backup,
  require_encrypted
    | doc "Require encrypted iOS backup so Messages, Call History, and full databases are included."
    | Bool
    | default
    = true,
  include_afc_media
    | doc "Also inspect/pull media exposed over Apple File Conduit when USB extraction runs."
    | Bool
    | default
    = false,
  udid
    | doc "Optional pinned iOS device UDID. When omitted, preflight selects the sole attached device."
    | _NonEmptyString
    | optional,
}
in

let _SourceSpecOverride = {
  kind | doc "Override source extraction driver kind." | _SourceKind | optional,
  require_encrypted | doc "Override encrypted backup requirement." | Bool | optional,
  include_afc_media | doc "Override AFC media inclusion." | Bool | optional,
  udid | doc "Override pinned iOS UDID." | _NonEmptyString | optional,
}
in

let _TargetSpec = {
  kind
    | doc "Target realization adapter kind."
    | _TargetKind
    | default
    = 'grapheneos_adb,
  machine_name
    | doc "Logical machine name from the OnixOS inventory."
    | _NonEmptyString,
  adb_serial
    | doc "Optional pinned ADB serial for grapheneos_adb targets."
    | _NonEmptyString
    | optional,
  android_user_id
    | doc "Android / GrapheneOS user profile ID (0 = Owner, 10+ = Secondary profile)."
    | _NonNegInt
    | default
    = 0,
  ssh_host
    | doc "Optional SSH host (user@host) for mobile_nixos_ssh / onixos_target."
    | _NonEmptyString
    | optional,
  staging_subdir
    | doc "Relative directory under target storage for staged import artifacts."
    | _RelativePath
    | default
    = "onix-transfer",
}
in

let _TargetSpecOverride = {
  kind | doc "Override target adapter kind." | _TargetKind | optional,
  machine_name | doc "Override logical machine name." | _NonEmptyString | optional,
  adb_serial | doc "Override pinned ADB serial." | _NonEmptyString | optional,
  android_user_id | doc "Override Android / GrapheneOS user profile ID." | _NonNegInt | optional,
  ssh_host | doc "Override SSH host." | _NonEmptyString | optional,
  staging_subdir | doc "Override staging subdirectory." | _RelativePath | optional,
}
in

let _CategoryRule = {
  mode
    | doc "Whether to extract and transfer this category losslessly or skip it."
    | _CategoryMode
    | default
    = 'lossless,
  collision_policy
    | doc "Deterministic conflict behavior when an entry already exists on the target."
    | _CollisionPolicy
    | default
    = 'skip_identical,
  include_attachments
    | doc "Include binary attachments (for messages/notes)."
    | Bool
    | default
    = true,
  tapback_mode
    | doc "How iMessage tapback reactions are represented in portable NDJSON."
    | _TapbackMode
    | default
    = 'annotate_text,
}
in

let _CategoryRuleOverride = {
  mode | doc "Override category transfer mode." | _CategoryMode | optional,
  collision_policy | doc "Override collision policy." | _CollisionPolicy | optional,
  include_attachments | doc "Override attachment inclusion." | Bool | optional,
  tapback_mode | doc "Override tapback reaction handling." | _TapbackMode | optional,
}
in

let _Categories = {
  media | doc "Photos and videos from DCIM." | _CategoryRule | default = {},
  voice_memos | doc "Voice memo audio recordings." | _CategoryRule | default = {},
  contacts | doc "AddressBook contacts exported as vCard 4.0 and sms-ie JSON." | _CategoryRule | default = { collision_policy = 'upsert_by_uid },
  calendars | doc "Calendar events exported as RFC 5545 iCalendar." | _CategoryRule | default = { collision_policy = 'upsert_by_uid },
  messages | doc "SMS, MMS, and iMessage history exported as sms-ie NDJSON." | _CategoryRule | default = { collision_policy = 'upsert_by_uid },
  calls | doc "Call history exported as sms-ie JSON." | _CategoryRule | default = { collision_policy = 'upsert_by_uid },
  apps | doc "Installed iOS bundle IDs mapped to Obtainium / Nix package intent." | _CategoryRule | default = { collision_policy = 'upsert_by_uid },
}
in

let _CategoriesOverride = {
  media | doc "Override media category rule." | _CategoryRuleOverride | optional,
  voice_memos | doc "Override voice_memos category rule." | _CategoryRuleOverride | optional,
  contacts | doc "Override contacts category rule." | _CategoryRuleOverride | optional,
  calendars | doc "Override calendars category rule." | _CategoryRuleOverride | optional,
  messages | doc "Override messages category rule." | _CategoryRuleOverride | optional,
  calls | doc "Override calls category rule." | _CategoryRuleOverride | optional,
  apps | doc "Override apps category rule." | _CategoryRuleOverride | optional,
}
in

let _ObtainiumAppSpec = {
  package_id
    | doc "Android package ID (e.g. org.thoughtcrime.securesms)."
    | _NonEmptyString,
  name
    | doc "Human-readable app display name."
    | _NonEmptyString,
  url
    | doc "Upstream release source URL for Obtainium (GitHub, F-Droid, Accrescent, etc.)."
    | _Url,
  fdroid_repo
    | doc "Optional F-Droid repository URL when sourced from F-Droid."
    | _Url
    | optional,
}
in

let _AppMapping = {
  display_name
    | doc "Logical application name across platforms."
    | _NonEmptyString,
  android
    | doc "Target GrapheneOS / Android Obtainium app declaration."
    | _ObtainiumAppSpec
    | optional,
  nixos_package
    | doc "Target nixpkgs attribute name for Mobile NixOS / OnixOS."
    | _NonEmptyString
    | optional,
  migration_note
    | doc "Explicit operator note for app-owned data export (e.g. Signal local backup)."
    | String
    | default
    = "",
}
in

let _validate_policy = fun policy =>
  let target = policy.target in
  let ssh_err =
    if (target.kind == 'mobile_nixos_ssh || target.kind == 'onixos_target)
      && !(std.record.has_field "ssh_host" target)
    then
      ["target.ssh_host is required when target.kind is mobile_nixos_ssh or onixos_target"]
    else
      []
  in
  let non_claims_err =
    let missing =
      _RequiredNonClaims
      |> std.array.filter (fun req => !(std.array.elem req policy.non_claims))
    in
    if std.array.length missing > 0 then
      ["policy.non_claims is missing required boundary declarations: %{std.string.join ", " missing}"]
    else
      []
  in
  let errors = ssh_err @ non_claims_err in
  if std.array.length errors == 0 then
    'Ok
  else
    'Error { message = std.string.join "; " errors }
in

let _TransferPolicyShape = {
  schema
    | doc "Pinned transfer policy schema identifier."
    | [| 'onix_device_transfer_policy_v1 |]
    | default
    = 'onix_device_transfer_policy_v1,
  source
    | doc "Source device extraction configuration."
    | _SourceSpec
    | default
    = {},
  target
    | doc "Target device materialization configuration."
    | _TargetSpec,
  categories
    | doc "Per-category deterministic extraction and collision policies."
    | _Categories
    | default
    = {},
  app_mappings
    | doc "Explicit map from iOS bundle ID to GrapheneOS Obtainium / Mobile NixOS packages."
    | { _ : _AppMapping }
    | default
    = {},
  include_default_app_mappings
    | doc "Merge curated FOSS default iOS->GrapheneOS/NixOS mappings below explicit app_mappings."
    | Bool
    | default
    = true,
  non_claims
    | doc "Explicit security and OS boundary non-claims acknowledged by this policy."
    | Array _NonEmptyString
    | default
    = _RequiredNonClaims,
}
in

let _TransferPolicy =
  std.contract.Sequence [
    _TransferPolicyShape,
    std.contract.from_validator _validate_policy,
  ]
in

let _TransferPolicyOverride = {
  source | doc "Override source spec." | _SourceSpecOverride | optional,
  target | doc "Override target spec." | _TargetSpecOverride | optional,
  categories | doc "Override category rules." | _CategoriesOverride | optional,
  app_mappings | doc "Override or add app mappings." | { _ : _AppMapping } | optional,
  include_default_app_mappings | doc "Override curated defaults inclusion." | Bool | optional,
  non_claims | doc "Override non-claims list." | Array _NonEmptyString | optional,
}
in

{
  SourceKind | doc "Supported source extraction drivers." = _SourceKind,
  TargetKind | doc "Supported target materialization adapters." = _TargetKind,
  CategoryMode | doc "Category inclusion mode." = _CategoryMode,
  CollisionPolicy | doc "Target conflict resolution mode." = _CollisionPolicy,
  TapbackMode | doc "iMessage tapback representation mode." = _TapbackMode,
  RequiredNonClaims | doc "Required OS boundary non-claims." = _RequiredNonClaims,

  SourceSpec | doc "Source extraction configuration." = _SourceSpec,
  SourceSpecOverride | doc "Companion override contract for SourceSpec." = _SourceSpecOverride,
  TargetSpec | doc "Target device configuration." = _TargetSpec,
  TargetSpecOverride | doc "Companion override contract for TargetSpec." = _TargetSpecOverride,
  CategoryRule | doc "Single data-category rule." = _CategoryRule,
  CategoryRuleOverride | doc "Companion override contract for CategoryRule." = _CategoryRuleOverride,
  Categories | doc "Keyed category rules." = _Categories,
  CategoriesOverride | doc "Companion override contract for Categories." = _CategoriesOverride,
  ObtainiumAppSpec | doc "GrapheneOS / Android Obtainium app declaration." = _ObtainiumAppSpec,
  AppMapping | doc "Cross-platform app mapping entry." = _AppMapping,
  TransferPolicy | doc "Validated deterministic device transfer policy." = _TransferPolicy,
  TransferPolicyOverride | doc "Companion override contract for TransferPolicy." = _TransferPolicyOverride,

  # Helper: extract Obtainium-shaped android-apps records from a TransferPolicy
  to_android_apps
    | doc "Project mapped Android apps from a TransferPolicy into OnixOS output.android.apps shape."
    = fun policy =>
      policy.app_mappings
      |> std.record.to_array
      |> std.array.filter (fun entry => std.record.has_field "android" entry.value)
      |> std.array.map (fun entry => {
        field = entry.value.android.package_id,
        value = {
          name = entry.value.android.name,
          url = entry.value.android.url,
        },
      })
      |> std.record.from_array,
}
