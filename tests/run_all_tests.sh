#!/usr/bin/env bash
# All host-side fixtures are disposable; no iOS app/container operation is run.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
mkdir -p "$ROOT/.work/tests"
OUT=$(mktemp -d "$ROOT/.work/tests/all.XXXXXX")
mkdir -p "$OUT/fixtures"
export TMPDIR="$OUT/fixtures/"
export PYTHONDONTWRITEBYTECODE=1
MAC_SDK=$(xcrun --sdk macosx --show-sdk-path)
ASAN_FLAG=""
if [[ "${WQ_ASAN:-0}" == "1" ]]; then
    ASAN_FLAG="-fsanitize=address -fno-omit-frame-pointer"
    export ASAN_OPTIONS="detect_leaks=0"
fi

# Every test program runs with a time limit (seconds; WQ_TEST_TIMEOUT
# overrides), so one hung fixture can't stall the suite or build preflight.
TEST_TIMEOUT=${WQ_TEST_TIMEOUT:-900}

# Runs "$@" and kills it after $1 seconds. Exit status 124 means it timed out.
# It runs in a process group of its own, and the whole group is killed, so a
# child it started (zip, python, a helper) can't outlive the limit.
run_bounded() {
    WQ_RUN_TIMED_OUT=0
    local limit=$1
    shift
    local fired
    fired=$(mktemp "${TMPDIR:-/tmp}/wq-timeout.XXXXXX")
    rm -f -- "$fired"
    perl -e 'setpgrp(0, 0); exec @ARGV or die "exec $ARGV[0]: $!\n"' -- "$@" &
    local pid=$!
    (
        sleep "$limit" &
        local sleeper=$!
        trap 'kill "$sleeper" 2>/dev/null; exit 0' TERM
        wait "$sleeper" 2>/dev/null || exit 0
        : > "$fired"
        kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || exit 0
        sleep 5
        kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
    ) &
    local watchdog=$!
    local status=0
    wait "$pid" 2>/dev/null || status=$?
    kill "$watchdog" 2>/dev/null || true
    wait "$watchdog" 2>/dev/null || true
    if [[ -e "$fired" ]]; then
        rm -f -- "$fired"
        WQ_RUN_TIMED_OUT=1
        return 124
    fi
    return "$status"
}

compile_run() {
    local name=$1
    local run_limit=$TEST_TIMEOUT
    if [[ "$name" == WQScanInodeCheckpointTests || "$name" == WQScanRecoveryTests ]]; then
        run_limit=${WQ_SCAN_TEST_TIMEOUT:-120}
    fi
    shift
    printf '\n== %s ==\n' "$name"
    xcrun --sdk macosx clang -fobjc-arc -fmodules -fmodules-cache-path="$OUT/modules-macos" \
        -isysroot "$MAC_SDK" -Wall -Wextra -Werror $ASAN_FLAG -I. "$@" \
        -framework Foundation -o "$OUT/$name" > "$OUT/$name-build.log" 2>&1 || {
            cat "$OUT/$name-build.log" >&2
            return 1
        }
    local status=0
    local run_env=()
    # The crash recorder test crashes on purpose and checks how: under
    # AddressSanitizer its signal handlers must stay out of the way.
    if [[ -n "$ASAN_FLAG" && "$name" == WQCrashTests ]]; then
        run_env=(env "ASAN_OPTIONS=$ASAN_OPTIONS:handle_segv=0:handle_sigbus=0:handle_abort=0:handle_sigill=0:handle_sigfpe=0")
    fi
    run_bounded "$run_limit" ${run_env[@]+"${run_env[@]}"} "$OUT/$name" > "$OUT/$name-run.log" 2>&1 || status=$?
    if [[ $status -ne 0 ]]; then
        cat "$OUT/$name-run.log" >&2
        local last_output
        last_output=$(tail -n 1 "$OUT/$name-run.log")
        if [[ "$WQ_RUN_TIMED_OUT" == 1 ]]; then
            echo "TIMEOUT: $name exceeded ${run_limit}s; last phase/output: ${last_output:-<no output>} (runner status 124)" >&2
        else
            echo "FAIL: $name exited with status $status; last phase/output: ${last_output:-<no output>}" >&2
        fi
        return 1
    fi
    tail -3 "$OUT/$name-run.log"
}

compile_run WQCoreTests WQCore.m tests/WQCoreTests.m
compile_run WQAccessSafetyTests tests/WQAccessSafetyTests.m
compile_run WQHotdogTests tests/WQHotdogTests.m
compile_run WQAccessMutationTests WQLocalization.m tests/WQAccessMutationTests.m WQCore.m WQHotdog.m
compile_run WQAccessTreeTests WQLocalization.m tests/WQAccessTreeTests.m WQCore.m WQHotdog.m
compile_run WQAccessMeasureTests WQLocalization.m tests/WQAccessMeasureTests.m WQCore.m WQHotdog.m
compile_run WQAccessCopyTests WQLocalization.m tests/WQAccessCopyTests.m WQCore.m WQHotdog.m
compile_run WQAccessScanTests WQLocalization.m tests/WQAccessScanTests.m WQCore.m WQHotdog.m
compile_run WQScanRecoveryTests -DWQ_ACCESS_TESTING WQScanTask.m WQLocalization.m tests/WQScanRecoveryTests.m WQCore.m WQHotdog.m
compile_run WQScanInodeCheckpointTests WQLocalization.m tests/WQScanInodeCheckpointTests.m WQCore.m WQHotdog.m
compile_run WQAppsCopyTests WQLocalization.m tests/WQAppsCopyTests.m WQCore.m WQHotdog.m
compile_run WQAppsSupportTests WQLocalization.m tests/WQAppsSupportTests.m
compile_run WQStoreIconsTests WQLocalization.m tests/WQStoreIconsTests.m
compile_run WQTextSupportTests tests/WQTextSupportTests.m
compile_run WQCacheSafetyTests tests/WQCacheSafetyTests.m
compile_run WQPlistEditorSupportTests tests/WQPlistEditorSupportTests.m
compile_run WQHexViewerHelpersTests tests/WQHexViewerHelpersTests.m
compile_run WQArchiveTests WQArchive.m WQLocalization.m tests/WQArchiveTests.m -lz
compile_run WQSyntaxTests WQSyntax.m tests/WQSyntaxTests.m
compile_run WQWebSupportTests tests/WQWebSupportTests.m
compile_run WQMediaStreamTests WQMediaStream.m WQLocalization.m tests/WQMediaStreamTests.m -framework AVFoundation -framework UniformTypeIdentifiers
compile_run WQSQLiteSaveTests WQLocalization.m WQCore.m WQHotdog.m tests/WQSQLiteSaveTests.m -lsqlite3
compile_run WQSQLiteSupportTests WQLocalization.m tests/WQSQLiteSupportTests.m -lsqlite3
compile_run WQTrashTests WQLocalization.m WQCore.m WQHotdog.m tests/WQTrashTests.m -lsqlite3
compile_run WQInspectorTests -DWQ_INSPECTOR_TESTING WQLocalization.m WQArchive.m WQInspector.m tests/WQInspectorTests.m -framework JavaScriptCore -lz
compile_run WQCrashTests WQCrash.m tests/WQCrashTests.m
compile_run WQLaunchServicesTests -DWQ_LS_TESTING WQLaunchServices.m WQLocalization.m tests/WQLaunchServicesTests.m

printf '\n== WQPatchTests (runtime filesystem and package tests) ==\n'
xcrun --sdk macosx swiftc -parse-as-library -D WQPATCH_TESTING -swift-version 5 -warnings-as-errors \
    WQPatch.swift tests/WQPatchTests.swift -framework CryptoKit -framework Security \
    -o "$OUT/WQPatchTests" > "$OUT/WQPatchTests-build.log" 2>&1 || {
        cat "$OUT/WQPatchTests-build.log" >&2
        exit 1
    }
patch_status=0
run_bounded "$TEST_TIMEOUT" "$OUT/WQPatchTests" > "$OUT/WQPatchTests-run.log" 2>&1 || patch_status=$?
if [[ $patch_status -ne 0 ]]; then
    cat "$OUT/WQPatchTests-run.log" >&2
    if [[ "$WQ_RUN_TIMED_OUT" == 1 ]]; then
        echo "TIMEOUT: WQPatchTests exceeded ${TEST_TIMEOUT}s" >&2
    else
        echo "FAIL: WQPatchTests exited with status $patch_status" >&2
    fi
    exit 1
fi
tail -5 "$OUT/WQPatchTests-run.log"

printf '\n== WallpaperLabTests (runtime archive/install/restore tests) ==\n'
xcrun --sdk macosx clang -Wall -Wextra -Werror -c exploit/wallpaper_zip.c \
    -o "$OUT/wallpaper_zip.o" > "$OUT/wallpaper_zip-build.log" 2>&1 || {
    cat "$OUT/wallpaper_zip-build.log" >&2
    exit 1
}
xcrun --sdk macosx swiftc -swift-version 5 -warnings-as-errors \
    WallpaperLabModels.swift SecureZIPArchive.swift WallpaperInstaller.swift \
    tests/WallpaperLabTests.swift "$OUT/wallpaper_zip.o" -lz \
    -o "$OUT/WallpaperLabTests" > "$OUT/WallpaperLabTests-build.log" 2>&1 || {
    cat "$OUT/WallpaperLabTests-build.log" >&2
    exit 1
}
wallpaper_status=0
run_bounded "$TEST_TIMEOUT" "$OUT/WallpaperLabTests" > "$OUT/WallpaperLabTests-run.log" 2>&1 || wallpaper_status=$?
if [[ $wallpaper_status -ne 0 ]]; then
    cat "$OUT/WallpaperLabTests-run.log" >&2
    if [[ "$WQ_RUN_TIMED_OUT" == 1 ]]; then
        echo "TIMEOUT: WallpaperLabTests exceeded ${TEST_TIMEOUT}s" >&2
    else
        echo "FAIL: WallpaperLabTests exited with status $wallpaper_status" >&2
    fi
    exit 1
fi
tail -5 "$OUT/WallpaperLabTests-run.log"

printf '\n== WQLocalizationTests (runtime, all languages) ==\n'
localization_status=0
run_bounded "$TEST_TIMEOUT" bash tests/run_localization_tests.sh > "$OUT/localization-runtime.log" 2>&1 || localization_status=$?
localization_timed_out=$WQ_RUN_TIMED_OUT
if [[ $localization_status -ne 0 ]]; then
    cat "$OUT/localization-runtime.log" >&2
    if [[ "$localization_timed_out" == 1 ]]; then
        echo "TIMEOUT: localization tests exceeded ${TEST_TIMEOUT}s; last output: $(tail -n 1 "$OUT/localization-runtime.log")" >&2
    else
        echo "FAIL: localization tests exited with status $localization_status" >&2
    fi
    exit 1
fi
tail -1 "$OUT/localization-runtime.log"

printf '\n== Python release and static UI checks ==\n'
python_status=0
run_bounded "$TEST_TIMEOUT" python3 -m unittest discover -s tests -p 'test_*.py' -v > "$OUT/python-tests.log" 2>&1 || python_status=$?
python_timed_out=$WQ_RUN_TIMED_OUT
if [[ $python_status -ne 0 ]]; then
    cat "$OUT/python-tests.log" >&2
    if [[ "$python_timed_out" == 1 ]]; then
        echo "TIMEOUT: Python tests exceeded ${TEST_TIMEOUT}s; last output: $(tail -n 1 "$OUT/python-tests.log")" >&2
    else
        echo "FAIL: Python tests exited with status $python_status" >&2
    fi
    exit 1
fi
tail -5 "$OUT/python-tests.log"
browser_status=0
run_bounded "$TEST_TIMEOUT" python3 tests/browser_ui_regressions.py > "$OUT/browser-ui.log" 2>&1 || browser_status=$?
browser_timed_out=$WQ_RUN_TIMED_OUT
cat "$OUT/browser-ui.log"
if [[ $browser_status -ne 0 ]]; then
    if [[ "$browser_timed_out" == 1 ]]; then
        echo "TIMEOUT: browser UI checks exceeded ${TEST_TIMEOUT}s; last output: $(tail -n 1 "$OUT/browser-ui.log")" >&2
    else
        echo "FAIL: browser UI checks exited with status $browser_status" >&2
    fi
    exit 1
fi

if [[ "${WQ_SKIP_IOS_CHECK:-0}" != 1 ]]; then
    printf '\n== Strict iOS arm64 syntax/link checks ==\n'
    IOS_SDK=$(xcrun --sdk iphoneos --show-sdk-path)
    MIN_OS=$(/usr/libexec/PlistBuddy -c 'Print :MinimumOSVersion' Info.plist)
    SWIFT_TARGET="arm64-apple-ios$MIN_OS"
    SWIFT_OBJECT="$OUT/WQShortcutsIntents.o"
    SWIFT_HEADER="$OUT/WQFiles-Swift.h"
    SWIFT_COMPAT_LIBS="$(dirname "$(dirname "$(xcrun --sdk iphoneos --find swiftc)")")/lib/swift/iphoneos"
    cat > "$OUT/appintents-protocols.json" <<'JSON'
["AppIntent","EntityQuery","AppEntity","TransientEntity","AppEnum","AppShortcutProviding","AppShortcutsProvider","AnyResolverProviding","AppIntentsPackage","DynamicOptionsProvider","_IntentValueRepresentable","_AssistantIntentsProvider","_GenerativeFunctionExtractable","IntentValueQuery","Resolver"]
JSON
    xcrun --sdk iphoneos swiftc -target "$SWIFT_TARGET" -sdk "$IOS_SDK" -module-name WQFiles -parse-as-library -O -whole-module-optimization \
        -swift-version 5 -warnings-as-errors -module-cache-path "$OUT/modules-swift" -import-objc-header WQShortcuts.h \
        -emit-module -emit-module-path "$OUT/WQFiles.swiftmodule" \
        -emit-objc-header-path "$SWIFT_HEADER" \
        -emit-const-values-path "$OUT/WQShortcutsIntents.swiftconstvalues" \
        -Xfrontend -const-gather-protocols-file -Xfrontend "$OUT/appintents-protocols.json" \
        -c WQShortcuts.swift WQPatch.swift WallpaperLabModels.swift SecureZIPArchive.swift \
        WallpaperLabService.swift WallpaperInstaller.swift WQWallpaperLabManager.swift \
        -o "$SWIFT_OBJECT" > "$OUT/ios-swift.log" 2>&1 || {
        cat "$OUT/ios-swift.log" >&2
        exit 1
    }
        [[ -f "$OUT/WQFiles.swiftmodule" ]] || { echo "swiftc wrote no WQFiles module" >&2; exit 1; }
    [[ -f "$SWIFT_HEADER" ]] || { echo "swiftc wrote no Objective-C bridge header" >&2; exit 1; }
    [[ -f "$SWIFT_OBJECT" ]] || { echo "swiftc wrote no Swift object" >&2; exit 1; }
    SOURCES=(WQCore.m WQAccess.m WQScanTask.m WQLocalization.m WQLaunchServices.m WQUI.m WQSharing.m WQApps.m WQCache.m WQPlistEditor.m WQHexViewer.m WQSQLiteViewer.m WQSQLiteSave.m WQHealth.m WQTrash.m WQArchive.m WQSyntax.m WQMediaStream.m WQWebServer.m WQTheme.m WQInspector.m WQShortcuts.m WQCrash.m WQHotdog.m exploit/wallpaper_zip.c main.m)
    FLAGS=(-fobjc-arc -fmodules "-fmodules-cache-path=$OUT/modules-ios" -arch arm64 "-miphoneos-version-min=$MIN_OS" -isysroot "$IOS_SDK" -Wall -Wextra -Werror -O2 -include "$SWIFT_HEADER")
    xcrun --sdk iphoneos clang -fsyntax-only "${FLAGS[@]}" "${SOURCES[@]}" > "$OUT/ios-syntax.log" 2>&1 || {
        cat "$OUT/ios-syntax.log" >&2
        exit 1
    }
    xcrun --sdk iphoneos clang "${FLAGS[@]}" -framework UIKit -framework Foundation -framework Security -framework UniformTypeIdentifiers -framework JavaScriptCore -lsqlite3 -lz \
        -weak_framework AppIntents -L "$IOS_SDK/usr/lib/swift" -L "$SWIFT_COMPAT_LIBS" \
        "${SOURCES[@]}" "$SWIFT_OBJECT" -o "$OUT/WQFiles-link-check" > "$OUT/ios-link.log" 2>&1 || {
        cat "$OUT/ios-link.log" >&2
        exit 1
    }
    printf 'iOS syntax and link checks: PASS\n'
else
    printf '\niOS syntax/link checks explicitly skipped (WQ_SKIP_IOS_CHECK=1).\n'
fi
plutil -lint Info.plist entitlements.plist | tee "$OUT/plist-lint.log"
for script in build.sh tests/*.sh; do
    bash -n "$script"
done
printf '\nAll requested regression suites passed. Logs retained in: %s\n' "$OUT"
