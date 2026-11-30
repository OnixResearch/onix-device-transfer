# SPDX-License-Identifier: Apache-2.0
# Declarative Android / GrapheneOS application manifest contracts.
#
# Separates declarative intent (`apps.ncl`) from pinned resolution (`apps.lock.json`)
# so phone provisioning is repeatable, verifiable, and idempotent across wipes.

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

let _HexSha256 =
  std.contract.from_predicate (fun value =>
    std.is_string value
    && (std.string.is_match "^[0-9a-fA-F]{64}$" value)
  )
in

let _SourceKind = [|
  'github_release,
  'fdroid,
  'mozilla_archive,
  'signal_direct,
  'direct_url,
  'adb_donor,
  'play_store,
|]
in

let _AppSource = {
  kind
    | doc "Upstream APK resolution driver."
    | _SourceKind,
  repo
    | doc "GitHub owner/repo for github_release sources (e.g. \"obsidianmd/obsidian-releases\")."
    | _NonEmptyString
    | optional,
  prefer_patterns
    | doc "Ordered regex preference patterns when selecting a GitHub release APK asset."
    | Array _NonEmptyString
    | default
    = [],
  exclude_patterns
    | doc "Substring exclusions when selecting a GitHub release APK asset."
    | Array _NonEmptyString
    | default
    = ["debug", "x86", "armeabi", "wear", "tv", "car", "auto"],
  include_prereleases
    | doc "Allow prerelease tags when resolving github_release sources (e.g. Audiobookshelf)."
    | Bool
    | default
    = false,
  fdroid_package
    | doc "F-Droid package ID override (defaults to the manifest record key)."
    | _NonEmptyString
    | optional,
  fdroid_repo
    | doc "F-Droid repository base URL."
    | _Url
    | default
    = "https://f-droid.org/repo",
  mozilla_product
    | doc "Mozilla archive product for mozilla_archive sources (\"fenix\" or \"focus\")."
    | [| 'fenix, 'focus |]
    | optional,
  url
    | doc "Direct APK URL (or directory index URL) for direct_url sources."
    | _Url
    | optional,
  url_regex
    | doc "Optional regex to extract the latest APK filename from a direct_url HTML index."
    | _NonEmptyString
    | optional,
  donor_serial
    | doc "Optional ADB serial of a donor device (e.g. Titan 2) for adb_donor split-APK snapshots."
    | _NonEmptyString
    | optional,
}
in

let _validate_app_source = fun src =>
  if src.kind == 'github_release && !(std.record.has_field "repo" src) then
    'Error { message = "github_release source requires `repo` (owner/name)" }
  else if src.kind == 'mozilla_archive && !(std.record.has_field "mozilla_product" src) then
    'Error { message = "mozilla_archive source requires `mozilla_product` ('fenix or 'focus)" }
  else if src.kind == 'direct_url && !(std.record.has_field "url" src) then
    'Error { message = "direct_url source requires `url`" }
  else
    'Ok
in

let _ValidatedAppSource =
  std.contract.Sequence [
    _AppSource,
    std.contract.from_validator _validate_app_source,
  ]
in

let _AppSpec = {
  name
    | doc "Human-readable app display name."
    | _NonEmptyString,
  source
    | doc "Upstream APK resolution specification."
    | _ValidatedAppSource,
  signer_sha256
    | doc "Optional pinned SHA-256 fingerprint of the APK signing certificate."
    | _HexSha256
    | optional,
  obtainium_url
    | doc "Optional Obtainium tracking URL projected into obtainium.json and OnixOS android-apps."
    | _Url
    | optional,
  note
    | doc "Optional operator note (e.g., Play Integrity requirement or sync instructions)."
    | String
    | default
    = "",
}
in

let _AppManifest = {
  schema
    | doc "Pinned declarative Android app manifest schema."
    | [| 'onix_android_apps_v1 |]
    | default
    = 'onix_android_apps_v1,
  machine_name
    | doc "Target OnixOS / GrapheneOS machine name."
    | _NonEmptyString
    | default
    = "pixel-graphene",
  target_user_id
    | doc "Android / GrapheneOS user profile ID (0 = Owner)."
    | _NonNegInt
    | default
    = 0,
  abi
    | doc "Target CPU ABI for APK asset selection (Pixel 9 / modern ARM64 = arm64-v8a)."
    | _NonEmptyString
    | default
    = "arm64-v8a",
  apps
    | doc "Keyed record mapping Android package ID -> AppSpec."
    | { _ : _AppSpec },
}
in

{
  SourceKind | doc "Supported APK resolution sources." = _SourceKind,
  AppSource | doc "Validated APK source specification." = _ValidatedAppSource,
  AppSpec | doc "Declarative Android application entry." = _AppSpec,
  AppManifest | doc "Declarative Android application manifest." = _AppManifest,

  to_obtainium_apps
    | doc "Project apps with `obtainium_url` into Obtainium import JSON shape."
    = fun manifest =>
      {
        apps =
          manifest.apps
          |> std.record.to_array
          |> std.array.filter (fun entry => std.record.has_field "obtainium_url" entry.value)
          |> std.array.map (fun entry => {
            id = entry.field,
            url = entry.value.obtainium_url,
            author = "onix-device-transfer",
            name = entry.value.name,
            additionalSettings = "{}",
          }),
      },
}
