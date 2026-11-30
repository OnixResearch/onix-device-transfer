# SPDX-License-Identifier: Apache-2.0
# Declarative GrapheneOS / Pixel 9 Pro Fold FOSS app manifest.
#
# Lock with:
#   onix-transfer apps lock --manifest examples/pixel-apps.ncl --out pixel-apps.lock.json --cache-dir ~/.cache/onix-apks
# Apply idempotently with:
#   onix-transfer apps apply --lock pixel-apps.lock.json --cache-dir ~/.cache/onix-apks --serial <ADB_SERIAL>

let apps_lib = import "../lib/apps.ncl" in

({
  machine_name = "pixel-9-pro-fold",
  target_user_id = 0,
  abi = "arm64-v8a",
  apps = {
    "at.bitfire.davdroid" = {
      name = "DAVx5",
      source = { kind = 'fdroid },
      obtainium_url = "https://f-droid.org/packages/at.bitfire.davdroid/",
    },
    "au.com.shiftyjelly.pocketcasts" = {
      name = "Pocket Casts",
      source = {
        kind = 'github_release,
        repo = "Automattic/pocket-casts-android",
        prefer_patterns = ["release"],
        exclude_patterns = ["wear", "automotive", "debug"],
      },
      obtainium_url = "https://github.com/Automattic/pocket-casts-android",
    },
    "ca.cgagnier.wlednativeandroid" = {
      name = "WLED Native",
      source = {
        kind = 'github_release,
        repo = "Moustachauve/WLED-App",
        prefer_patterns = ["WLED-Native-"],
      },
      obtainium_url = "https://github.com/Moustachauve/WLED-App",
    },
    "com.audiobookshelf.app" = {
      name = "Audiobookshelf",
      source = {
        kind = 'github_release,
        repo = "advplyr/audiobookshelf-app",
        prefer_patterns = ["release"],
        include_prereleases = true,
      },
      obtainium_url = "https://github.com/advplyr/audiobookshelf-app",
    },
    "com.duckduckgo.mobile.android" = {
      name = "DuckDuckGo",
      source = {
        kind = 'github_release,
        repo = "duckduckgo/Android",
        prefer_patterns = ["play-release", "release"],
      },
      obtainium_url = "https://github.com/duckduckgo/Android",
    },
    "com.geeksville.mesh" = {
      name = "Meshtastic",
      source = {
        kind = 'github_release,
        repo = "meshtastic/Meshtastic-Android",
        prefer_patterns = ["fdroid-arm64-v8a-release", "fdroid-release"],
        exclude_patterns = ["google", "debug", "x86", "armeabi"],
      },
      obtainium_url = "https://github.com/meshtastic/Meshtastic-Android",
    },
    "com.github.tmo1.sms_ie" = {
      name = "SMS Import / Export",
      source = {
        kind = 'github_release,
        repo = "tmo1/sms-ie",
        prefer_patterns = ["standard-release", "release"],
      },
      obtainium_url = "https://github.com/tmo1/sms-ie",
    },
    "com.ichi2.anki" = {
      name = "AnkiDroid",
      source = {
        kind = 'github_release,
        repo = "ankidroid/Anki-Android",
        prefer_patterns = ["arm64-v8a"],
        exclude_patterns = ["parallel", "x86", "armeabi", "debug"],
      },
      obtainium_url = "https://github.com/ankidroid/Anki-Android",
    },
    "com.limelight" = {
      name = "Moonlight",
      source = {
        kind = 'github_release,
        repo = "moonlight-stream/moonlight-android",
        prefer_patterns = ["nonRoot-release", "release"],
        exclude_patterns = ["root-release", "debug"],
      },
      obtainium_url = "https://github.com/moonlight-stream/moonlight-android",
    },
    "com.nononsenseapps.feeder" = {
      name = "Feeder",
      source = { kind = 'fdroid },
      obtainium_url = "https://f-droid.org/packages/com.nononsenseapps.feeder/",
    },
    "com.shatteredpixel.shatteredpixeldungeon" = {
      name = "Shattered Pixel Dungeon",
      source = {
        kind = 'github_release,
        repo = "00-Evan/shattered-pixel-dungeon",
        prefer_patterns = ["Android"],
      },
      obtainium_url = "https://github.com/00-Evan/shattered-pixel-dungeon",
    },
    "com.tailscale.ipn" = {
      name = "Tailscale",
      source = { kind = 'fdroid },
      obtainium_url = "https://f-droid.org/packages/com.tailscale.ipn/",
    },
    "com.termux" = {
      name = "Termux",
      source = {
        kind = 'github_release,
        repo = "termux/termux-app",
        prefer_patterns = ["github-debug_arm64-v8a", "arm64-v8a"],
        exclude_patterns = ["universal", "x86", "armeabi"],
      },
      obtainium_url = "https://github.com/termux/termux-app",
    },
    "com.wireguard.android" = {
      name = "WireGuard",
      source = {
        kind = 'direct_url,
        url = "https://download.wireguard.com/android-client/",
        url_regex = "com.wireguard.android-",
      },
      obtainium_url = "https://download.wireguard.com/android-client/",
    },
    "eu.siacs.conversations" = {
      name = "Conversations",
      source = { kind = 'fdroid },
      obtainium_url = "https://f-droid.org/packages/eu.siacs.conversations/",
    },
    "io.anuke.mindustry" = {
      name = "Mindustry",
      source = { kind = 'fdroid },
      obtainium_url = "https://f-droid.org/packages/io.anuke.mindustry/",
    },
    "io.anytype.app" = {
      name = "Anytype",
      source = {
        kind = 'github_release,
        repo = "anyproto/anytype-kotlin",
        prefer_patterns = ["arm64-v8a"],
      },
      obtainium_url = "https://github.com/anyproto/anytype-kotlin",
    },
    "io.bluewallet.bluewallet" = {
      name = "BlueWallet",
      source = {
        kind = 'github_release,
        repo = "BlueWallet/BlueWallet",
        prefer_patterns = ["BlueWallet-"],
      },
      obtainium_url = "https://github.com/BlueWallet/BlueWallet",
    },
    "io.element.android.x" = {
      name = "Element X",
      source = {
        kind = 'github_release,
        repo = "element-hq/element-x-android",
        prefer_patterns = ["fdroid-arm64-v8a-release-signed", "fdroid", "arm64-v8a"],
      },
      obtainium_url = "https://github.com/element-hq/element-x-android",
    },
    "io.heckel.ntfy" = {
      name = "ntfy",
      source = { kind = 'fdroid },
      obtainium_url = "https://f-droid.org/packages/io.heckel.ntfy/",
    },
    "io.homeassistant.companion.android.minimal" = {
      name = "Home Assistant (FOSS)",
      source = {
        kind = 'github_release,
        repo = "home-assistant/android",
        prefer_patterns = ["app-minimal-release"],
        exclude_patterns = ["full", "wear", "car", "quest", "debug"],
      },
      obtainium_url = "https://github.com/home-assistant/android",
    },
    "md.obsidian" = {
      name = "Obsidian",
      source = {
        kind = 'github_release,
        repo = "obsidianmd/obsidian-releases",
        prefer_patterns = ["Obsidian-"],
      },
      obtainium_url = "https://github.com/obsidianmd/obsidian-releases",
    },
    "org.b3log.siyuan" = {
      name = "SiYuan",
      source = {
        kind = 'github_release,
        repo = "siyuan-note/siyuan",
        prefer_patterns = ["siyuan-"],
      },
      obtainium_url = "https://github.com/siyuan-note/siyuan",
    },
    "org.jellyfin.mobile" = {
      name = "Jellyfin",
      source = {
        kind = 'github_release,
        repo = "jellyfin/jellyfin-android",
        prefer_patterns = ["libre-release", "release"],
        exclude_patterns = ["proprietary", "debug"],
      },
      obtainium_url = "https://github.com/jellyfin/jellyfin-android",
    },
    "org.joinmastodon.android" = {
      name = "Mastodon",
      source = {
        kind = 'github_release,
        repo = "mastodon/mastodon-android",
        prefer_patterns = ["githubRelease", "release"],
      },
      obtainium_url = "https://github.com/mastodon/mastodon-android",
    },
    "org.mozilla.firefox" = {
      name = "Firefox",
      source = {
        kind = 'mozilla_archive,
        mozilla_product = 'fenix,
      },
      obtainium_url = "https://archive.mozilla.org/pub/fenix/releases/",
    },
    "org.mozilla.focus" = {
      name = "Firefox Focus",
      source = {
        kind = 'mozilla_archive,
        mozilla_product = 'focus,
      },
      obtainium_url = "https://archive.mozilla.org/pub/focus/releases/",
    },
    "org.telegram.messenger.web" = {
      name = "Telegram (Direct APK)",
      source = {
        kind = 'direct_url,
        url = "https://telegram.org/dl/android/apk",
      },
      obtainium_url = "https://telegram.org/android",
    },
    "org.thoughtcrime.securesms" = {
      name = "Signal",
      source = { kind = 'signal_direct },
      obtainium_url = "https://updates.signal.org/android/latest.json",
    },
    "xyz.blueskyweb.app" = {
      name = "Bluesky",
      source = {
        kind = 'github_release,
        repo = "bluesky-social/social-app",
        prefer_patterns = ["Bluesky-"],
      },
      obtainium_url = "https://github.com/bluesky-social/social-app",
    },
  },
}) | apps_lib.AppManifest
