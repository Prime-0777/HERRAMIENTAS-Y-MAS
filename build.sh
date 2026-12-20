#!/usr/bin/env bash
# Builds WQ Files 3105 for iOS. WQ_VALIDATE_ONLY=1 validates and retains the
# signed .app without packaging an IPA.
# The app policy is iOS 15.0 or later; the SDK version is intentionally not the
# deployment target. Set WQFILES_FINAL_IPA to override the publication path.
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$ROOT"
MINIMUM_IOS_VERSION=15.0
# iOS 27 goes by the SDK the binary names (PR #111). On the iPhone Duo's open
# screen an SDK 26 app gets a phone-sized window with black bars, an SDK 27.0
# app still leaves a strip on the right for the status bar, and only SDK 27.1
# or later fills the whole screen. Built with an older Xcode (this Mac stays
# on macOS 15, where Xcode 27 doesn't run), the binary is stamped with this SDK
# after linking; the code is the same, and iOS 15 to 18 don't read the stamp.
# A real Xcode 27.1 or later needs no stamp.
MINIMUM_SDK_STAMP=27.1
FINAL_IPA=${WQFILES_FINAL_IPA:-"WQ Files 3105.ipa"}

# Publish only after the host regression suite passes. The packaged artifact
# still needs device validation, but this prevents a known-broken source tree
# from replacing the release IPA. The runner is required: a missing runner
# fails the build. WQ_SKIP_PREFLIGHT=1 is the only bypass and says so loudly.
PREFLIGHT_RUNNER="$ROOT/tests/run_all_tests.sh"
if [[ "${WQ_SKIP_PREFLIGHT:-0}" == 1 ]]; then
    {
        echo "************************************************************"
        echo "WARNING: build.sh regression preflight SKIPPED (WQ_SKIP_PREFLIGHT=1)."
        echo "This does not imply whether tests/run_all_tests.sh passed separately."
        echo "************************************************************"
    } >&2
else
    if [[ ! -f "$PREFLIGHT_RUNNER" ]]; then
        echo "preflight runner missing: $PREFLIGHT_RUNNER" >&2
        echo "restore it, or set WQ_SKIP_PREFLIGHT=1 to build without the regression gate" >&2
        exit 1
    fi
    # Through bash, so a lost executable bit cannot silently skip the gate.
    bash "$PREFLIGHT_RUNNER" || {
        echo "preflight failed: $PREFLIGHT_RUNNER (no IPA written)" >&2
        exit 1
    }
fi
if [[ "$FINAL_IPA" != /* ]]; then
    FINAL_IPA="$ROOT/$FINAL_IPA"
fi
FINAL_DIR=$(dirname -- "$FINAL_IPA")
if [[ ! -d "$FINAL_DIR" ]]; then
    echo "final IPA directory does not exist: $FINAL_DIR" >&2
    exit 1
fi

plist_value() {
    plutil -extract "$1" raw -o - "$2"
}

# "sdk" or "minos" from the binary's LC_BUILD_VERSION.
build_version_field() {
    xcrun vtool -show-build "$2" 2>/dev/null | awk -v field="$1" '$1 == field { print $2; exit }'
}

# An SDK version as one number to compare, major and minor: 27.1 -> 2701,
# 27 -> 2700, 27.1.2 -> 2701. Fails for anything else.
sdk_number() {
    [[ "$1" =~ ^([0-9]+)(\.([0-9]+))?(\.[0-9]+)?$ ]] || return 1
    printf '%d\n' $(( 10#${BASH_REMATCH[1]} * 100 + 10#${BASH_REMATCH[3]:-0} ))
}

fail() {
    echo "build validation failed: $*" >&2
    exit 1
}

# Every action WQShortcuts.swift declares has to be in the metadata: a file
# that is there but lists nothing gives an app without actions.
check_shortcut_actions() {
    local metadata="$1/Metadata.appintents/extract.actionsdata" intent count=0
    for intent in $(sed -n 's/^struct \([A-Za-z0-9_]*\): AppIntent.*/\1/p' "$ROOT/WQShortcuts.swift"); do
        grep -q "\"$intent\"" "$metadata" || fail "the Shortcuts metadata does not list $intent"
        count=$((count + 1))
    done
    [[ "$count" -gt 0 ]] || fail "WQShortcuts.swift declares no Shortcuts actions"
}

EXPECTED_BUNDLE_ID=$(plist_value CFBundleIdentifier Info.plist)
EXPECTED_VERSION=$(plist_value CFBundleShortVersionString Info.plist)
EXPECTED_BUILD=$(plist_value CFBundleVersion Info.plist)
EXPECTED_MINIMUM_OS=$(plist_value MinimumOSVersion Info.plist)
# The default signature keeps the App Group needed by worse_query. For hotd0g
# the app also needs com.apple.developer.siri: sign with a Siri-enabled
# profile and WQ_ENTITLEMENTS=entitlements-hotd0g.plist (or add the same key in
# the sideloading tool's Custom Entitlements).
ENTITLEMENTS=${WQ_ENTITLEMENTS:-$ROOT/entitlements.plist}
[[ -f "$ENTITLEMENTS" ]] || fail "entitlements file not found: $ENTITLEMENTS"
SIGNING_IDENTITY=${WQ_CODESIGN_IDENTITY:-}
PROVISIONING_PROFILE_PATH=${WQ_PROVISIONING_PROFILE_PATH:-}
SIGNING_CERTIFICATE_PATH=${WQ_SIGNING_CERTIFICATE_PATH:-}
SIGNING_KEYCHAIN_PATH=${WQ_SIGNING_KEYCHAIN_PATH:-}
if [[ -n "$SIGNING_IDENTITY" || -n "$PROVISIONING_PROFILE_PATH" \
   || -n "$SIGNING_CERTIFICATE_PATH" || -n "$SIGNING_KEYCHAIN_PATH" ]]; then
    [[ -n "$SIGNING_IDENTITY" && -n "$PROVISIONING_PROFILE_PATH" \
       && -n "$SIGNING_CERTIFICATE_PATH" ]] || \
        fail "certificate signing requires an identity, provisioning profile, and signing certificate"
    [[ -f "$PROVISIONING_PROFILE_PATH" ]] || fail "provisioning profile not found"
    [[ -f "$SIGNING_CERTIFICATE_PATH" ]] || fail "signing certificate not found"
    if [[ -n "$SIGNING_KEYCHAIN_PATH" ]]; then
        [[ -f "$SIGNING_KEYCHAIN_PATH" ]] || fail "signing keychain not found"
    fi
fi
APP_GROUP=$(/usr/libexec/PlistBuddy -c 'Print :com.apple.security.application-groups:0' "$ENTITLEMENTS")
[[ -n "$APP_GROUP" ]] || fail "$(basename "$ENTITLEMENTS") has no App Group"
# WQ Files' folder (Backups, AppBackups) shows in the Files app only with both
# keys on; 0.9.12 and 0.9.13 shipped without it.
for key in UIFileSharingEnabled LSSupportsOpeningDocumentsInPlace; do
    [[ "$(plist_value "$key" Info.plist)" == "true" ]] || \
        fail "Info.plist $key must be true (WQ Files' folder in the Files app)"
done
[[ "$EXPECTED_MINIMUM_OS" == "$MINIMUM_IOS_VERSION" ]] || \
    fail "Info.plist minimum OS $EXPECTED_MINIMUM_OS does not match build policy $MINIMUM_IOS_VERSION"

OUT=$(mktemp -d "$FINAL_DIR/.WQFiles-build.XXXXXX")
IPA_TMP=""
if [[ "${WQ_VALIDATE_ONLY:-0}" != 1 ]]; then
    IPA_TMP=$(mktemp "$FINAL_DIR/.WQFiles.ipa.XXXXXX")
    rm -f -- "$IPA_TMP"
fi
CHECK_DIR=""
cleanup() {
    if [[ -n "${OUT:-}" && -d "$OUT" ]]; then rm -rf -- "$OUT"; fi
    if [[ -n "${IPA_TMP:-}" && -e "$IPA_TMP" ]]; then rm -f -- "$IPA_TMP"; fi
    if [[ -n "${CHECK_DIR:-}" && -d "$CHECK_DIR" ]]; then rm -rf -- "$CHECK_DIR"; fi
}
trap cleanup EXIT

SIGNING_ENTITLEMENTS="$ENTITLEMENTS"
PROFILE_PLIST=""
if [[ -n "$PROVISIONING_PROFILE_PATH" ]]; then
    PROFILE_PLIST="$OUT/provisioning-profile.plist"
    security cms -D -i "$PROVISIONING_PROFILE_PATH" > "$PROFILE_PLIST" || \
        fail "the provisioning profile could not be decoded"
    SIGNING_ENTITLEMENTS="$OUT/signing-entitlements.plist"
    python3 "$ROOT/scripts/prepare_signing_entitlements.py" \
        "$ENTITLEMENTS" "$PROFILE_PLIST" "$EXPECTED_BUNDLE_ID" \
        "$SIGNING_CERTIFICATE_PATH" "$SIGNING_ENTITLEMENTS" || \
        fail "the provisioning profile cannot authorize this app's entitlements"
fi

APP="$OUT/Payload/WQFiles.app"
mkdir -p "$APP"
if [[ -n "$PROVISIONING_PROFILE_PATH" ]]; then
    cp "$PROVISIONING_PROFILE_PATH" "$APP/embedded.mobileprovision"
fi
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
# Shortcuts actions: App Intents exist in Swift only (and only from iOS 16: on
# Shortcuts actions use App Intents, and patch packages expose an Objective-C
# bridge. iOS 15 lacks App Intents, so it is weak-linked below. Compile both
# Swift sources as one module. The compiler also
# writes what the actions declare (titles, parameters) for the metadata step
# further down.
SWIFT_TARGET="arm64-apple-ios$MINIMUM_IOS_VERSION"
SWIFT_OBJECT="$OUT/WQShortcutsIntents.o"
# Below iOS 15.4 the Swift object asks for the toolchain's static
# compatibility libraries (swiftCompatibility56, ...), which aren't in the SDK.
SWIFT_COMPAT_LIBS="$(dirname "$(dirname "$(xcrun --sdk iphoneos --find swiftc)")")/lib/swift/iphoneos"
cat > "$OUT/appintents-protocols.json" <<'JSON'
["AppIntent","EntityQuery","AppEntity","TransientEntity","AppEnum","AppShortcutProviding","AppShortcutsProvider","AnyResolverProviding","AppIntentsPackage","DynamicOptionsProvider","_IntentValueRepresentable","_AssistantIntentsProvider","_GenerativeFunctionExtractable","IntentValueQuery","Resolver"]
JSON
xcrun --sdk iphoneos swiftc -target "$SWIFT_TARGET" -sdk "$SDK" -module-name WQFiles -parse-as-library -O -whole-module-optimization \
    -swift-version 5 -warnings-as-errors -module-cache-path "$OUT/ModuleCache" -import-objc-header WQShortcuts.h \
    -emit-module -emit-module-path "$OUT/WQFiles.swiftmodule" \
    -emit-objc-header-path "$OUT/WQFiles-Swift.h" \
    -emit-const-values-path "$OUT/WQShortcutsIntents.swiftconstvalues" \
    -Xfrontend -const-gather-protocols-file -Xfrontend "$OUT/appintents-protocols.json" \
    -c WQShortcuts.swift WQPatch.swift WallpaperLabModels.swift SecureZIPArchive.swift \
    WallpaperLabService.swift WallpaperInstaller.swift WQWallpaperLabManager.swift -o "$SWIFT_OBJECT"
[[ -f "$SWIFT_OBJECT" && -f "$OUT/WQShortcutsIntents.swiftconstvalues" ]] || fail "swiftc wrote no Shortcuts object or constant values"
[[ -f "$OUT/WQFiles.swiftmodule" ]] || fail "swiftc wrote no WQFiles module"
[[ -f "$OUT/WQFiles-Swift.h" ]] || fail "swiftc wrote no Objective-C bridge header"
echo "Swift compile: PASS ($SWIFT_TARGET)"
echo "Objective-C compile and Swift link: starting"
xcrun --sdk iphoneos clang -fobjc-arc -fmodules -fmodules-cache-path="$OUT/ModuleCache" -arch arm64 \
    -include "$OUT/WQFiles-Swift.h" \
    -miphoneos-version-min="$MINIMUM_IOS_VERSION" \
    -isysroot "$SDK" -Wall -Wextra -Werror -O2 ${WQ_EXTRA_CFLAGS:-} \
    -framework UIKit -framework Foundation -framework Security -framework UniformTypeIdentifiers -framework JavaScriptCore \
    -weak_framework AppIntents \
    WQCore.m WQAccess.m WQScanTask.m WQLocalization.m WQLaunchServices.m WQUI.m WQSharing.m WQApps.m WQCache.m WQPlistEditor.m WQHexViewer.m WQSQLiteViewer.m WQSQLiteSave.m WQHealth.m WQTrash.m WQArchive.m WQSyntax.m WQMediaStream.m WQWebServer.m WQTheme.m WQInspector.m WQShortcuts.m WQCrash.m WQHotdog.m exploit/wallpaper_zip.c main.m "$SWIFT_OBJECT" \
    -L "$SDK/usr/lib/swift" -L "$SWIFT_COMPAT_LIBS" -Xlinker -rpath -Xlinker /usr/lib/swift -lsqlite3 -lz -o "$APP/WQFiles"
echo "Objective-C compile and Swift link: PASS"
LINKED_SDK=$(build_version_field sdk "$APP/WQFiles")
LINKED_SDK_NUMBER=$(sdk_number "$LINKED_SDK") || fail "can't read the SDK the binary is linked with (vtool reported '$LINKED_SDK')"
if (( LINKED_SDK_NUMBER < $(sdk_number "$MINIMUM_SDK_STAMP") )); then
    xcrun vtool -set-build-version ios "$MINIMUM_IOS_VERSION" "$MINIMUM_SDK_STAMP" -replace \
        -output "$APP/WQFiles" "$APP/WQFiles" >/dev/null || fail "vtool could not stamp SDK $MINIMUM_SDK_STAMP"
    echo "linked with iOS SDK $LINKED_SDK; stamped SDK $MINIMUM_SDK_STAMP (full screen on the iPhone Duo)"
fi
cp Info.plist "$APP/Info.plist"
# What the Shortcuts app reads to list the actions: without this folder in the
# app, the Swift code is there but no action shows up.
SWIFT_TOOLCHAIN=$(dirname "$(dirname "$(dirname "$(xcrun --sdk iphoneos --find swiftc)")")")
XCODE_BUILD=$(xcodebuild -version 2>/dev/null | awk '/Build version/ { print $3 }') || true
printf '%s\n' "$ROOT/WQShortcuts.swift" > "$OUT/appintents-sources.txt"
printf '%s\n' "$OUT/WQShortcutsIntents.swiftconstvalues" > "$OUT/appintents-constvalues.txt"
xcrun appintentsmetadataprocessor --output "$APP" --toolchain-dir "$SWIFT_TOOLCHAIN" --module-name WQFiles \
    --sdk-root "$SDK" --xcode-version "${XCODE_BUILD:-unknown}" --platform-family iOS \
    --deployment-target "$MINIMUM_IOS_VERSION" --target-triple "$SWIFT_TARGET" \
    --source-file-list "$OUT/appintents-sources.txt" --swift-const-vals-list "$OUT/appintents-constvalues.txt" \
    --force >"$OUT/appintents.log" 2>&1 || { cat "$OUT/appintents.log" >&2; fail "the Shortcuts metadata could not be written"; }
[[ -f "$APP/Metadata.appintents/extract.actionsdata" ]] || fail "the app has no Shortcuts metadata (Metadata.appintents)"
check_shortcut_actions "$APP"
# App icon with the iOS 18+ dark and tinted variants (issue #47): a catalog
# built from icons/ and compiled by actool into Assets.car plus the classic
# PNGs; its CFBundleIcons replace the plain PNG list in Info.plist.
ICON_CATALOG="$OUT/Icons.xcassets"
mkdir -p "$ICON_CATALOG/AppIcon.appiconset"
cp icons/AppIcon1024.png icons/AppIcon1024-dark.png icons/AppIcon1024-tinted.png "$ICON_CATALOG/AppIcon.appiconset/"
cat > "$ICON_CATALOG/Contents.json" <<'JSON'
{ "info" : { "author" : "xcode", "version" : 1 } }
JSON
cat > "$ICON_CATALOG/AppIcon.appiconset/Contents.json" <<'JSON'
{
  "images" : [
    { "filename" : "AppIcon1024.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" },
    { "appearances" : [ { "appearance" : "luminosity", "value" : "dark" } ],
      "filename" : "AppIcon1024-dark.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" },
    { "appearances" : [ { "appearance" : "luminosity", "value" : "tinted" } ],
      "filename" : "AppIcon1024-tinted.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" }
  ],
  "info" : { "author" : "xcode", "version" : 1 }
}
JSON
xcrun actool "$ICON_CATALOG" --compile "$APP" --platform iphoneos \
    --minimum-deployment-target "$MINIMUM_IOS_VERSION" --target-device iphone --target-device ipad \
    --app-icon AppIcon --output-partial-info-plist "$OUT/icon-info.plist" \
    --errors --warnings --output-format human-readable-text >/dev/null || fail "actool could not compile the app icon"
[[ -f "$APP/Assets.car" ]] || fail "actool wrote no Assets.car"
for key in CFBundleIcons 'CFBundleIcons~ipad'; do
    /usr/libexec/PlistBuddy -c "Delete :$key" "$APP/Info.plist" >/dev/null 2>&1 || true
done
/usr/libexec/PlistBuddy -c "Merge $OUT/icon-info.plist" "$APP/Info.plist" >/dev/null
[[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIcons:CFBundlePrimaryIcon:CFBundleIconName' "$APP/Info.plist")" == AppIcon ]] || \
    fail "Info.plist has no catalog app icon"
for lproj in "$ROOT"/*.lproj; do
    [[ -d "$lproj" ]] && cp -R "$lproj" "$APP/"
done
# The example themes ship in the app (Settings → Theme shows them built in).
if compgen -G "$ROOT/themes/*.wqtheme" >/dev/null; then
    mkdir -p "$APP/Themes"
    cp "$ROOT"/themes/*.wqtheme "$APP/Themes/"
fi
# Every version's release notes ship in the app (Settings → Release Notes, #75).
if compgen -G "$ROOT/RELEASE_NOTES_*.md" >/dev/null; then
    mkdir -p "$APP/ReleaseNotes"
    cp "$ROOT"/RELEASE_NOTES_*.md "$APP/ReleaseNotes/"
fi
# The commit the build comes from, so a Log names the exact build: every
# preview shares one version and build number. "+" marks local changes.
BUILD_COMMIT=$(git -C "$ROOT" rev-parse --short=7 HEAD 2>/dev/null || true)
if [[ -n "$BUILD_COMMIT" ]]; then
    git -C "$ROOT" diff --quiet HEAD -- 2>/dev/null || BUILD_COMMIT="$BUILD_COMMIT+"
    /usr/libexec/PlistBuddy -c "Add :WQBuildCommit string $BUILD_COMMIT" "$APP/Info.plist" >/dev/null
fi
plutil -convert binary1 "$APP/Info.plist"
if [[ -n "$PROVISIONING_PROFILE_PATH" ]]; then
    if [[ -n "$SIGNING_KEYCHAIN_PATH" ]]; then
        codesign -f -s "$SIGNING_IDENTITY" --keychain "$SIGNING_KEYCHAIN_PATH" \
            --entitlements "$SIGNING_ENTITLEMENTS" "$APP"
    else
        codesign -f -s "$SIGNING_IDENTITY" --entitlements "$SIGNING_ENTITLEMENTS" "$APP"
    fi
else
    codesign -f -s - --entitlements "$ENTITLEMENTS" "$APP"
fi

validate_app() {
    local app_path=$1
    [[ -x "$app_path/WQFiles" ]] || fail "missing executable in $app_path"
    [[ -f "$app_path/Info.plist" ]] || fail "missing Info.plist in $app_path"
    [[ -f "$app_path/Metadata.appintents/extract.actionsdata" ]] || fail "missing Shortcuts metadata in $app_path"
    if [[ -n "$PROVISIONING_PROFILE_PATH" ]]; then
        [[ -f "$app_path/embedded.mobileprovision" ]] || fail "signed app has no embedded provisioning profile"
    fi
    check_shortcut_actions "$app_path"
    [[ "$(plist_value CFBundleIdentifier "$app_path/Info.plist")" == "$EXPECTED_BUNDLE_ID" ]] || \
        fail "bundle identifier does not match source metadata"
    [[ "$(plist_value CFBundleShortVersionString "$app_path/Info.plist")" == "$EXPECTED_VERSION" ]] || \
        fail "short version does not match source metadata"
    [[ "$(plist_value CFBundleVersion "$app_path/Info.plist")" == "$EXPECTED_BUILD" ]] || \
        fail "build version does not match source metadata"
    [[ "$(plist_value MinimumOSVersion "$app_path/Info.plist")" == "$EXPECTED_MINIMUM_OS" ]] || \
        fail "minimum OS does not match source metadata"
    # The binary itself: still from iOS 15.0, and named SDK 27.1 or later.
    local binary_sdk binary_minos binary_sdk_number
    binary_sdk=$(build_version_field sdk "$app_path/WQFiles")
    binary_minos=$(build_version_field minos "$app_path/WQFiles")
    [[ "$binary_minos" == "$MINIMUM_IOS_VERSION" ]] || \
        fail "the binary's minimum OS is '$binary_minos', not $MINIMUM_IOS_VERSION"
    binary_sdk_number=$(sdk_number "$binary_sdk") || fail "can't read the binary's SDK ('$binary_sdk')"
    (( binary_sdk_number >= $(sdk_number "$MINIMUM_SDK_STAMP") )) || \
        fail "the binary names SDK $binary_sdk, older than $MINIMUM_SDK_STAMP: not full screen on the iPhone Duo"
    codesign --verify --deep --strict "$app_path"
    local signed_entitlements
    signed_entitlements=$(codesign -d --entitlements :- "$app_path" 2>&1) || \
        fail "unable to inspect signed entitlements"
    [[ "$signed_entitlements" == *"$APP_GROUP"* ]] || \
        fail "signed app is missing required App Group $APP_GROUP"
}

if [[ "${WQ_VALIDATE_ONLY:-0}" == 1 ]]; then
    validate_app "$APP"
    VALIDATION_APP=${WQ_VALIDATION_APP_PATH:-"$ROOT/.work/build/WQFiles.app"}
    if [[ "$VALIDATION_APP" != /* ]]; then
        VALIDATION_APP="$ROOT/$VALIDATION_APP"
    fi
    if [[ -e "$VALIDATION_APP" || -L "$VALIDATION_APP" ]]; then
        fail "validation app destination already exists: $VALIDATION_APP"
    fi
    mkdir -p "$(dirname -- "$VALIDATION_APP")"
    cp -R "$APP" "$VALIDATION_APP"
    echo "application validation: PASS"
    echo "validation-only mode: retained $VALIDATION_APP; IPA packaging skipped"
    exit 0
fi

# Package to a same-directory temporary sibling, then validate the actual ZIP
# contents and signature. The final path is untouched until all checks pass.
(cd "$OUT" && zip -qry "$IPA_TMP" Payload)
unzip -tqq "$IPA_TMP"
CHECK_DIR=$(mktemp -d "$OUT/ipa-check.XXXXXX")
unzip -q "$IPA_TMP" -d "$CHECK_DIR"
validate_app "$CHECK_DIR/Payload/WQFiles.app"
mv -f -- "$IPA_TMP" "$FINAL_IPA"
IPA_TMP=""
echo "wrote $FINAL_IPA"
