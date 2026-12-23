#!/usr/bin/env python3
from __future__ import annotations   # "X | None" hints on Xcode's Python 3.9

import os
import plistlib
import re
import stat
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build.sh"


FAKE_XCRUN = r'''#!/bin/sh
set -eu
if [ "$1" = "--sdk" ] && [ "$3" = "--show-sdk-path" ]; then
    printf '%s\n' "$FAKE_SDK"
    exit 0
fi
if [ "$1" = "--sdk" ] && [ "$3" = "clang" ]; then
    if [ -n "${FAKE_CLANG_ARGS:-}" ]; then printf '%s\n' "$@" > "$FAKE_CLANG_ARGS"; fi
    included_header=
    previous=
    for argument in "$@"; do
        if [ "$previous" = "-include" ]; then included_header=$argument; fi
        previous=$argument
    done
    test -n "$included_header" && test -f "$included_header"
    output=
    previous=
    for argument in "$@"; do
        if [ "$previous" = "-o" ]; then output=$argument; fi
        previous=$argument
    done
    test -n "$output"
    printf '#!/bin/sh\nexit 0\n' > "$output"
    chmod +x "$output"
    exit 0
fi
if [ "$1" = "--sdk" ] && [ "$3" = "--find" ]; then
    printf '%s\n' "$FAKE_SDK/toolchain/usr/bin/$4"
    exit 0
fi
if [ "$1" = "--sdk" ] && [ "$3" = "swiftc" ]; then
    output=
    constants=
    module=
    header=
    previous=
    for argument in "$@"; do
        if [ "$previous" = "-o" ]; then output=$argument; fi
        if [ "$previous" = "-emit-const-values-path" ]; then constants=$argument; fi
        if [ "$previous" = "-emit-module-path" ]; then module=$argument; fi
        if [ "$previous" = "-emit-objc-header-path" ]; then header=$argument; fi
        previous=$argument
    done
    test -n "$output" && test -n "$constants" && test -n "$module" && test -n "$header"
    test -f WQShortcuts.swift && test -f WQPatch.swift
    test -f WallpaperLabModels.swift && test -f SecureZIPArchive.swift
    test -f WallpaperLabService.swift && test -f WallpaperInstaller.swift
    test -f WQWallpaperLabManager.swift
    rm -f -- "$output" "$constants" "$module" "$header"
    printf 'fixture object\n' > "$output"
    printf '[]\n' > "$constants"
    if [ "${FAKE_NO_SWIFT_MODULE:-0}" != 1 ]; then printf 'fixture module\n' > "$module"; fi
    if [ "${FAKE_NO_SWIFT_HEADER:-0}" != 1 ]; then
        printf '#import <Foundation/Foundation.h>\n@interface WQPatchManager : NSObject\n@end\n' > "$header"
    fi
    exit 0
fi
if [ "$1" = "appintentsmetadataprocessor" ]; then
    output=
    sources=
    previous=
    for argument in "$@"; do
        if [ "$previous" = "--output" ]; then output=$argument; fi
        if [ "$previous" = "--source-file-list" ]; then sources=$argument; fi
        previous=$argument
    done
    test -n "$output"
    if [ "${FAKE_NO_INTENTS:-0}" != 1 ]; then
        mkdir -p "$output/Metadata.appintents"
        if [ "${FAKE_EMPTY_INTENTS:-0}" = 1 ]; then
            printf '{"actions":{}}\n' > "$output/Metadata.appintents/extract.actionsdata"
        else
            # One entry per action the Swift source declares, like the real tool.
            sed -n 's/^struct \([A-Za-z0-9_]*\): AppIntent.*/"\1"/p' "$(cat "$sources")" > "$output/Metadata.appintents/extract.actionsdata"
        fi
    fi
    exit 0
fi
if [ "$1" = "vtool" ]; then
    # The build version lives beside the fake binary; a fresh link names
    # FAKE_LINKED_SDK (default 26.2, like Xcode 26) and minimum 15.0.
    if [ "$2" = "-show-build" ]; then
        if [ -f "$3.fake-build" ]; then read -r minos sdk < "$3.fake-build"
        else minos=15.0; sdk=${FAKE_LINKED_SDK:-26.2}; fi
        printf '%s:\nLoad command 9\n      cmd LC_BUILD_VERSION\n platform IOS\n    minos %s\n      sdk %s\n' "$3" "$minos" "$sdk"
        exit 0
    fi
    if [ "$2" = "-set-build-version" ]; then
        if [ -n "${FAKE_VTOOL_LOG:-}" ]; then printf '%s\n' "$*" >> "$FAKE_VTOOL_LOG"; fi
        if [ "${FAKE_VTOOL_FAIL:-0}" = 1 ]; then exit 1; fi
        output=
        previous=
        for argument in "$@"; do
            if [ "$previous" = "-output" ]; then output=$argument; fi
            previous=$argument
        done
        test -n "$output"
        if [ "${FAKE_VTOOL_IGNORED:-0}" != 1 ]; then printf '%s %s\n' "$4" "$5" > "$output.fake-build"; fi
        exit 0
    fi
    exit 2
fi
if [ "$1" = "actool" ]; then
    compile=
    partial=
    previous=
    for argument in "$@"; do
        if [ "$previous" = "--compile" ]; then compile=$argument; fi
        if [ "$previous" = "--output-partial-info-plist" ]; then partial=$argument; fi
        previous=$argument
    done
    test -n "$compile" && test -n "$partial"
    test -f "$2/AppIcon.appiconset/AppIcon1024-dark.png"
    test -f "$2/AppIcon.appiconset/AppIcon1024-tinted.png"
    printf 'fixture catalog\n' > "$compile/Assets.car"
    printf 'fixture icon\n' > "$compile/AppIcon60x60@2x.png"
    cat > "$partial" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIcons</key><dict><key>CFBundlePrimaryIcon</key><dict>
<key>CFBundleIconFiles</key><array><string>AppIcon60x60</string></array>
<key>CFBundleIconName</key><string>AppIcon</string></dict></dict>
</dict></plist>
PLIST
    exit 0
fi
exit 2
'''

FAKE_CODESIGN = r'''#!/bin/sh
set -eu
last=
for argument in "$@"; do last=$argument; done
if [ "$1" = "-f" ]; then
    entitlements=
    previous=
    for argument in "$@"; do
        if [ "$previous" = "--entitlements" ]; then entitlements=$argument; fi
        previous=$argument
    done
    mkdir -p "$last/_CodeSignature"
    printf 'fixture signature\n' > "$last/_CodeSignature/CodeResources"
    if [ "${FAKE_DROP_GROUP:-0}" = 1 ]; then
        printf '<plist version="1.0"><dict/></plist>\n' > "$last/.fake-entitlements.plist"
    else
        cp "$entitlements" "$last/.fake-entitlements.plist"
    fi
    exit 0
fi
if [ "$1" = "--verify" ]; then
    test -x "$last/WQFiles"
    test -f "$last/_CodeSignature/CodeResources"
    exit 0
fi
if [ "$1" = "-d" ]; then
    /usr/bin/plutil -convert xml1 -o - "$last/.fake-entitlements.plist"
    exit 0
fi
exit 2
'''

FAKE_ZIP = r'''#!/bin/sh
set -eu
if [ "${FAKE_ZIP_FAIL:-0}" = 1 ]; then
    echo 'injected zip failure' >&2
    exit 9
fi
exec /usr/bin/zip "$@"
'''

FAKE_UNZIP = r'''#!/bin/sh
set -eu
exec /usr/bin/unzip "$@"
'''


class DeclaredTypeTests(unittest.TestCase):
    def test_patch_package_types_are_declared(self):
        with (ROOT / "Info.plist").open("rb") as plist_file:
            info = plistlib.load(plist_file)
        declarations = info.get("UTImportedTypeDeclarations", [])
        extensions = {
            extension
            for declaration in declarations
            for extension in declaration.get("UTTypeTagSpecification", {}).get("public.filename-extension", [])
        }
        self.assertTrue({"3105", "3105pass", "tendies"} <= extensions)

    def test_installed_tab_and_patch_runtime_suite_are_wired(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        runner = (ROOT / "tests" / "run_all_tests.sh").read_text(encoding="utf-8")
        self.assertIn("WQInstalledViewController", main)
        self.assertIn("WQNavigationController *installedNav", main)
        self.assertIn("validatePatchWithPath", main)
        self.assertIn("importPatchWithSourcePath", main)
        self.assertIn("restorePatchWithPath", main)
        self.assertIn("createPatchWithContainer", main)
        self.assertIn("WQPatchCreateViewController", main)
        self.assertIn("createPatchWithBundleIDs", main)
        self.assertIn("wq_patch_application_target_map(dataContainers, launchServicesSnapshot)", main)
        self.assertIn("tableView.allowsMultipleSelection = YES", main)
        self.assertIn('@"Project name"', main)
        self.assertIn('@"Author (optional)"', main)
        self.assertIn('@"Password (leave blank for public)"', main)
        self.assertIn('@"Private Patch"', main)
        self.assertIn("wq_patch_application_containers(bundleIDs", main)
        self.assertIn("wq_grant(container)", main)
        self.assertIn('@"Edit Workspace"', main)
        patch_tests = (ROOT / "tests" / "WQPatchTests.swift").read_text(encoding="utf-8")
        self.assertIn("testWorkspaceSeededPatchCreation", patch_tests)
        self.assertIn("if (![ext isEqualToString:@\"tendies\"] && !info)", main)
        self.assertIn('WQLocalizedNullable(@"Invalid or unsupported patch package.")', main)
        self.assertIn("tests/WQPatchTests.swift", runner)
        self.assertIn("WQPatchTests (runtime filesystem and package tests)", runner)
        self.assertIn("wq_patch_hides_package_metadata", main)
        self.assertIn('@"Protected 3105 patch"', main)
        self.assertIn("if (!hidesMetadata)", main)
        self.assertIn("wq_write_from_file_if_unchanged(dest, source, confirmed, error)", main)
        self.assertIn('@"Restore to Original Location"', main)
        self.assertIn("wq_backup_original_path(current.path)", main)
        self.assertIn("wq_write_from_file_with_backup(original, backup, &unit, error)", main)
        self.assertNotIn(
            '[NSString stringWithFormat:@"%@\\n%@", path.lastPathComponent, targets]',
            main,
        )

    def test_home_author_credit_matches_kolbicz_button_type_and_is_red(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        home_start = main.index("@implementation WQPrismHomeViewController")
        home_end = main.index("@implementation WQHotdogCarrierPicker", home_start)
        home = main[home_start:home_end]
        footer_start = home.index("- (UIView *)buildFooter")
        footer_end = home.index("\n- (", footer_start + 1)
        footer = home[footer_start:footer_end]

        kolbicz_start = footer.index("UIButtonConfiguration *xcfg")
        kolbicz_end = footer.index("UIButton *x =", kolbicz_start)
        kolbicz = footer[kolbicz_start:kolbicz_end]
        myk_start = footer.index("UIButtonConfiguration *mykCfg")
        myk_end = footer.index("UIButton *myk =", myk_start)
        myk = footer[myk_start:myk_end]

        self.assertIn('xcfg.title = @"@_kolbicz";', kolbicz)
        self.assertIn("UIButtonConfiguration plainButtonConfiguration", kolbicz)
        self.assertIn("xcfg.buttonSize = UIButtonConfigurationSizeSmall", kolbicz)
        self.assertIn("xcfg.baseForegroundColor = UIColor.secondaryLabelColor", kolbicz)
        self.assertIn("mykCfg.title = wq_patch_credit_name();", myk)
        self.assertIn("UIButtonConfiguration plainButtonConfiguration", myk)
        self.assertIn("mykCfg.buttonSize = UIButtonConfigurationSizeSmall", myk)
        self.assertIn("mykCfg.baseForegroundColor = UIColor.systemRedColor", myk)
        self.assertNotIn("mykCfg.attributedTitle", myk)
        self.assertNotIn("UIFontTextStyleCaption2", myk)

        root_start = main.index("@implementation WQRootViewController")
        root_footer = main.index("- (UIView *)authorFooter", root_start)
        root_footer_end = main.index("\n- (", root_footer + 1)
        self.assertIn("UIFontTextStyleCaption2", main[root_footer:root_footer_end])

    def test_home_does_not_check_or_announce_upstream_updates(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        for obsolete_update_path in (
            "source.json",
            "wq_check_for_update",
            "wq_open_update",
            "checkForUpdate",
            "showUpdateBanner",
            "_updateBanner",
            "_availableVersion",
            "WQUpdateAvailable",
            "WQUpdateCheckedAt",
            "WQ Files %@ is available",
        ):
            with self.subTest(path=obsolete_update_path):
                self.assertNotIn(obsolete_update_path, main)

    def test_installed_empty_state_is_compact_and_imports_patch_packages(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        installed_start = main.index("@implementation WQInstalledViewController")
        view_did_load_start = main.index("- (void)viewDidLoad", installed_start)
        settings_start = main.index("- (void)openPatchSettings", view_did_load_start)
        toolbar = main[view_did_load_start:settings_start]
        self.assertIn(
            "self.navigationItem.rightBarButtonItems = @[addItem, settingsItem];",
            toolbar,
        )
        self.assertNotIn("self.navigationItem.leftBarButtonItem", toolbar)
        self.assertIn('self.title = WQLocalizedNullable(@"Installed")', toolbar)
        self.assertIn('self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever', toolbar)

        import_start = main.index("- (void)importPatchFromEmptyState", settings_start)
        import_end = main.index("- (void)updateEmptyState", import_start)
        self.assertIn('presentPickerForExtensions:@[@"3105", @"3105pass"]', main[import_start:import_end])

        empty_start = import_end
        empty_end = main.index("- (void)viewWillAppear", empty_start)
        empty_state = main[empty_start:empty_end]
        self.assertIn("[card.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:24]", empty_state)
        self.assertIn("[card.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-24]", empty_state)
        self.assertIn("[card.centerYAnchor constraintEqualToAnchor:container.centerYAnchor]", empty_state)
        self.assertIn("[stack.topAnchor constraintEqualToAnchor:card.contentView.topAnchor constant:34]", empty_state)
        self.assertIn("[stack.bottomAnchor constraintEqualToAnchor:card.contentView.bottomAnchor constant:-34]", empty_state)
        self.assertNotIn("minimumCardHeight", empty_state)
        self.assertIn("[weakSelf importPatchFromEmptyState]", empty_state)

        self.assertIn("initForOpeningContentTypes:types asCopy:YES", main)
        picker_start = main.index(
            "- (void)documentPicker:(UIDocumentPickerViewController *)controller",
            empty_end,
        )
        picker_end = main.index("- (void)validateAndInstallImportedPatchAtPendingPath:", picker_start)
        picker_flow = main[picker_start:picker_end]
        self.assertIn("importPatchWithSourcePath:source.path", picker_flow)
        self.assertIn("validateAndInstallImportedPatchAtPendingPath:copy", picker_flow)
        self.assertIn('wq_alert(self, @"Import Failed"', picker_flow)
        picker_policy_start = main.index("- (void)presentPickerForExtensions:", settings_start)
        picker_policy_end = main.index("- (void)documentPicker:", picker_policy_start)
        self.assertIn("picker.allowsMultipleSelection = NO", main[picker_policy_start:picker_policy_end])
        validation_start = main.index("- (void)validateAndInstallImportedPatchAtPendingPath:", picker_start)
        validation_end = main.index("- (void)promptToValidateImportedPatchAtPath:", validation_start)
        validation_flow = main[validation_start:validation_end]
        self.assertIn("inspectPatchWithPath:copy", validation_flow)
        self.assertIn('@"Invalid or unsupported patch package."', validation_flow)
        install_start = main.index("- (void)validateImportedPatchAtPath:", validation_end)
        install_end = main.index("- (void)showPatchDetailsAtPath:", install_start)
        install_flow = main[install_start:install_end]
        self.assertIn("validatePatchWithPath:copy", install_flow)
        self.assertIn("reloadPatchesWithCompletion:", install_flow)

    def test_installed_prewarms_reuses_changed_files_and_swipes_to_safe_delete(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        installed_start = main.index("@implementation WQInstalledViewController")
        installed_end = main.index("\n@end", installed_start)
        installed = main[installed_start:installed_end]

        tabs_start = main.index("@implementation WQPrismTabController")
        tabs_end = main.index("\n@end", tabs_start)
        self.assertIn("[installed prepareLibrary]", main[tabs_start:tabs_end])

        reload_start = installed.index("- (void)reloadPatchesRefreshingPath:")
        reload_end = installed.index("- (NSArray<NSString *> *)visiblePaths", reload_start)
        reload = installed[reload_start:reload_end]
        self.assertIn("st_ctimespec.tv_nsec", installed)
        self.assertIn("previousSignature &&", reload)
        self.assertIn("if (unchanged)", reload)
        self.assertIn("if (previousInfo[path]) infos[path] = previousInfo[path];", reload)
        self.assertIn("if (previousStates[path]) states[path] = previousStates[path];", reload)
        self.assertIn("inspectPatchWithPath:path", reload)
        self.assertIn("reloadPatchesRefreshingPath:path", installed)
        self.assertIn("UIApplicationDidBecomeActiveNotification", installed)

        details_start = main.index("@implementation WQPatchDetailsViewController")
        details_end = main.index("\n@end", details_start)
        details = main[details_start:details_end]
        details_load_start = details.index("- (void)viewDidLoad")
        details_load_end = details.index("- (void)viewWillAppear", details_load_start)
        details_load = details[details_load_start:details_load_end]
        self.assertIn("if (_information)", details_load)
        self.assertIn("if (!_status) [self reloadStatus];", details_load)
        self.assertIn("information:info", installed)
        self.assertIn("status:_patchStates[path]", installed)
        self.assertIn("patchAtPathHasUnchangedSignature", details)

        swipe_start = installed.index("- (UISwipeActionsConfiguration *)tableView:")
        swipe_end = installed.index("- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:", swipe_start)
        swipe = installed[swipe_start:swipe_end]
        self.assertIn("UIContextualActionStyleDestructive", swipe)
        self.assertIn('WQLocalizedNullable(@"Delete")', swipe)
        self.assertIn("[self deletePatchAtPath:path completion:completionHandler]", swipe)
        self.assertIn("configuration.performsFirstActionWithFullSwipe = NO", swipe)

        delete_start = installed.index("- (void)deletePatchAtPath:")
        delete_end = installed.index("- (void)updateSearchResultsForSearchController:", delete_start)
        delete = installed[delete_start:delete_end]
        self.assertIn("[WQPatchManager deletePatchWithPath:path error:&error]", delete)
        self.assertIn("[self->_patchPaths removeObject:path]", delete)
        self.assertIn("[infos removeObjectForKey:path]", delete)
        self.assertIn("[states removeObjectForKey:path]", delete)

        selection_start = installed.index("- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:")
        selection_end = installed.index("- (void)showCreatePatchAlertPrivate:", selection_start)
        self.assertIn("[self showPatchDetailsAtPath:path source:source]", installed[selection_start:selection_end])
        self.assertIn('_patchLoadError.length && !_isLoading', installed)
        self.assertIn('WQLocalizedNullable(@"Installed")', installed)
        self.assertIn('WQVerbatim(_patchLoadError)', installed)
        self.assertIn('@"invalid"', reload)
        self.assertIn("[strongSelf reloadPatches]", installed)
        self.assertIn("reloadPatchesWithCompletion:", installed)

        manager = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        delete_storage_start = manager.index("@objc(deletePatchWithPath:error:)")
        delete_storage_end = manager.index("private static func currentProject", delete_storage_start)
        delete_storage = manager[delete_storage_start:delete_storage_end]
        self.assertIn("url.deletingLastPathComponent().standardizedFileURL == documents", delete_storage)
        self.assertIn("values.isRegularFile == true, values.isSymbolicLink != true", delete_storage)
        self.assertIn("try fileManager.removeItem(at: url)", delete_storage)
        self.assertNotIn("removeItem(at: documents)", delete_storage)

    def test_new_patch_discovery_and_source_paths_use_authorized_roots(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        load_start = main.index("- (void)loadAvailableTargets")
        load_end = main.index("- (NSInteger)numberOfSectionsInTableView", load_start)
        load = main[load_start:load_end]
        self.assertIn("dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0)", load)
        self.assertIn("wq_ls_target_discovery_snapshot()", load)
        self.assertIn("wq_patch_data_container_target_map_from_snapshot(launchServicesSnapshot)", load)
        self.assertEqual(load.count("wq_ls_target_discovery_snapshot()"), 1)
        self.assertIn("wq_patch_application_target_map(dataContainers, launchServicesSnapshot)", load)
        self.assertIn("wq_patch_app_group_target_map_from_snapshot(launchServicesSnapshot)", load)
        self.assertIn("dispatch_get_main_queue()", load)
        self.assertIn("dispatch_group_create()", load)
        self.assertEqual(load.count("dispatch_group_async(targetMapGroup, discoveryQueue"), 2)
        self.assertIn("dispatch_group_notify(targetMapGroup, discoveryQueue", load)
        application_task_start = load.index("dispatch_group_async(targetMapGroup, discoveryQueue, ^{")
        application_task_end = load.index("});", application_task_start)
        app_group_task_start = load.index(
            "dispatch_group_async(targetMapGroup, discoveryQueue, ^{",
            application_task_end,
        )
        app_group_task_end = load.index("});", app_group_task_start)
        self.assertIn(
            "wq_patch_data_container_target_map_from_snapshot(launchServicesSnapshot)",
            load[application_task_start:application_task_end],
        )
        self.assertIn(
            "wq_patch_app_group_target_map_from_snapshot(launchServicesSnapshot)",
            load[app_group_task_start:app_group_task_end],
        )
        self.assertIn("!strongSelf->_targetsLoading", load)
        self.assertIn("strongSelf->_targetSelectionGeneration == selectionGeneration", load)
        self.assertIn("self->_targetSelectionGeneration++", main)
        self.assertIn("Containers/Data/Application", main)
        self.assertIn("Containers/Shared/AppGroup", main)
        self.assertIn("wq_patch_structural_container_for_path(itemPath, current.isDir)", main)
        self.assertIn("wq_patch_container_root_matches_target(", main)
        self.assertIn("groupIdentityMatches == applicationIdentityMatches", main)
        self.assertIn("groupIdentityMatches != pathIsAppGroup", main)
        self.assertIn("groupIdentityMatches != [identifier hasPrefix:@\"group.\"]", main)
        self.assertIn("canonicalSourceContainer.length\n                ? (appGroupFoldersByPath", load)
        self.assertIn("wq_patch_container_access_report(sourceContainer, NO)", main)
        self.assertIn("sourceIsAppGroup:sourceIsAppGroup", main)
        self.assertIn("sourceError ?: (wq_display_names_loaded()", load)
        self.assertIn("strongSelf->_targetLoadError = loadError", load)
        self.assertIn('cell.detailTextLabel.text = _targetLoadError', main)
        create_start = main.index("- (void)createPatch\n{")
        create_end = main.index("- (void)cancel", create_start)
        create = main[create_start:create_end]
        self.assertNotIn("wq_group_id_for_container", create)
        self.assertNotIn("wq_bundle_id_for_container", create)
        self.assertNotIn("wq_patch_container_root_matches_target", create)
        menu_start = main.index("- (UIContextMenuConfiguration *)menuConfigurationForItem:")
        menu_end = main.index("if (container.length)", menu_start)
        menu = main[menu_start:menu_end]
        self.assertNotIn("wq_container_label", menu)
        self.assertNotIn("wq_patch_container_root_matches_target", menu)
        self.assertIn(
            "dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0)",
            main[main.index("fileCompletion:^(NSString *patchName"):],
        )
        file_completion_start = main.index("fileCompletion:^(NSString *patchName")
        self.assertLess(
            main.index("wq_ls_target_discovery_snapshot()", file_completion_start),
            main.index("createPatchWithContainer:sourceContainer", file_completion_start),
        )
        data_map_start = main.index(
            "wq_patch_data_container_target_map_from_snapshot(NSDictionary<NSString *, id> *launchServicesSnapshot)\n{"
        )
        data_map_end = main.index(
            "static NSDictionary<NSString *, NSDictionary<NSString *, id> *> *wq_patch_application_target_map(",
            data_map_start,
        )
        data_map = main[data_map_start:data_map_end]
        self.assertIn('launchServicesSnapshot[@"containerPaths"]', data_map)
        self.assertIn('launchServicesSnapshot[@"containerBundleIDs"]', data_map)
        group_map_start = main.index(
            "wq_patch_app_group_target_map_from_snapshot(NSDictionary<NSString *, id> *launchServicesSnapshot)\n{"
        )
        group_map_end = main.index(
            "static NSString *wq_patch_resolved_app_group_container_for_identifier",
            group_map_start,
        )
        group_map = main[group_map_start:group_map_end]
        self.assertIn('launchServicesSnapshot[@"appGroupFolders"]', group_map)
        self.assertIn("wq_patch_container_path_has_supported_shape", group_map)
        services = (ROOT / "WQLaunchServices.m").read_text(encoding="utf-8")
        snapshot_start = services.index("NSDictionary<NSString *, id> *wq_ls_target_discovery_snapshot(void)")
        snapshot_end = services.index("\n}", snapshot_start)
        snapshot = services[snapshot_start:snapshot_end]
        self.assertIn("@synchronized (wq_ls_lock())", snapshot)
        self.assertIn("wq_load_ls_names_locked()", snapshot)
        for key in (
            "containerPaths",
            "containerBundleIDs",
            "appGroupFolders",
            "bundleContainers",
            "bundleContainerBundleIDs",
        ):
            self.assertIn(f'@"{key}"', snapshot)
        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        self.assertIn("isAppGroup == bundleID.hasPrefix(\"group.\")", patch)
        self.assertIn("sourceIsAppGroup == bundle.hasPrefix(\"group.\")", patch)
        self.assertIn("forBundleIdentifier: bundle,\n            isAppGroup: sourceIsAppGroup", patch)
        self.assertIn("testNewPatchSourceCreationBuildsRelativePackages", (
            ROOT / "tests" / "WQPatchTests.swift"
        ).read_text(encoding="utf-8"))
        patch_tests = (ROOT / "tests" / "WQPatchTests.swift").read_text(encoding="utf-8")
        self.assertIn("testNewPatchSourceClassificationRejectsAmbiguousApplicationIDs", patch_tests)
        self.assertIn('bundleIdentifiers: ["group.com.example.patchtests"]', patch_tests)
        self.assertIn("testNewPatchSourceCreationRejectsEscapesAndSymlinks", (
            ROOT / "tests" / "WQPatchTests.swift"
        ).read_text(encoding="utf-8"))

    def test_apply_patch_resolves_only_engine_supported_container_roots(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        group_start = main.index(
            "static NSString *wq_patch_resolved_app_group_container_for_identifier("
        )
        app_start = main.index(
            "static NSString *wq_patch_resolved_application_container_for_identifier(",
            group_start,
        )
        app_end = main.index(
            "static NSDictionary<NSString *, id> *wq_patch_container_access_report(",
            app_start,
        )
        group_resolver = main[group_start:app_start]
        app_resolver = main[app_start:app_end]
        self.assertIn("wq_patch_container_path_has_supported_shape(path, &isAppGroup)", group_resolver)
        self.assertIn("!isAppGroup", group_resolver)
        self.assertIn('target[@"type"] isEqualToString:@"Application"', app_resolver)
        self.assertIn("wq_patch_container_path_has_supported_shape(path, &isAppGroup)", app_resolver)
        self.assertIn("isAppGroup ||", app_resolver)
        self.assertIn("wq_bundle_id_for_container(path)", app_resolver)

        resolver_start = main.index(
            "static NSDictionary<NSString *, NSString *> *wq_patch_application_containers("
        )
        resolver_end = main.index(
            "static NSArray<NSDictionary *> *wq_patch_target_details(",
            resolver_start,
        )
        target_resolver = main[resolver_start:resolver_end]
        self.assertIn(
            "wq_patch_resolved_application_container_for_identifier(bundleID, applications)",
            target_resolver,
        )
        self.assertNotIn('NSString *container = target[@"container"]', target_resolver)

        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        canonical_root_start = patch.index(
            "static func canonicalRoot(\n        _ url: URL,\n        forBundleIdentifier bundleID: String,\n        isAppGroup: Bool"
        )
        canonical_root_end = patch.index("\n    static func validateDirectory", canonical_root_start)
        canonical_root = patch[canonical_root_start:canonical_root_end]
        self.assertIn("let applicationMarker =", canonical_root)
        self.assertIn("let appGroupMarker =", canonical_root)
        self.assertIn("UUID(uuidString: components.last ?? \"\") != nil", canonical_root)
        self.assertIn("let permitted = isAppGroup", canonical_root)

    def test_apply_patch_refreshes_state_and_shows_restore_in_red(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        details_start = main.index("@implementation WQPatchDetailsViewController")
        details_end = main.index("@implementation WQPatchOperationViewController", details_start)
        details = main[details_start:details_end]
        self.assertIn('if (![_status[@"state"] isEqualToString:@"not_installed"]) return NO;', details)
        self.assertIn('- (BOOL)canRestorePatch', details)
        restore_state_start = main.index("static BOOL wq_patch_status_can_restore(")
        restore_state_end = main.index("\n}", restore_state_start)
        restore_state = main[restore_state_start:restore_state_end]
        self.assertIn('status[@"canRestore"]', restore_state)
        self.assertIn('![status[@"state"] isEqualToString:@"failed"]', restore_state)
        self.assertIn("return wq_patch_status_can_restore(_status);", details)
        self.assertGreaterEqual(details.count('[self canRestorePatch]'), 4)
        installed_context_start = main.rindex("- (void)showPatchDetailsAtPath:")
        installed_context_end = main.index("- (void)askBundleAndPasswordFor:", installed_context_start)
        installed_context = main[installed_context_start:installed_context_end]
        self.assertIn("wq_patch_status_can_restore(stateInfo)", installed_context)
        self.assertIn("cell.textLabel.textColor = UIColor.systemRedColor", details)
        self.assertIn("cell.imageView.tintColor = UIColor.systemRedColor", details)
        operation_start = main.rindex("- (void)performPatchOperationAtPath:")
        operation = main[operation_start:]
        self.assertLess(
            operation.index("applyPatchWithPath:path"),
            operation.index("[details reloadStatus]"),
        )
        self.assertIn("[details reloadStatus]", operation)
        self.assertIn("NSString *detail = ok", operation)
        self.assertIn("WQPatchManager applyPatchWithPath:path", operation)

    def test_patch_import_uses_conditional_unlock_and_done_after_reload(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        flow_start = main.index("- (void)validateAndInstallImportedPatchAtPendingPath:")
        flow_end = main.index("- (void)showPatchDetailsAtPath:", flow_start)
        flow = main[flow_start:flow_end]
        self.assertIn('if ([summary[@"isPasswordProtected"] boolValue])', flow)
        self.assertIn('password:@"" packageID:summary[@"packageID"]', flow)
        self.assertIn('wq_alert_controller(\n        WQVerbatim(@"Unlock")', flow)
        self.assertIn('wq_alert_action(WQVerbatim(@"Unlock")', flow)
        self.assertIn("unlock.enabled = NO", flow)
        self.assertIn("WQPatchImportAuthentication", flow)
        self.assertIn("[self promptToValidateImportedPatchAtPath:copy packageID:packageID]", flow)
        self.assertIn('wq_alert_action(@"Cancel"', flow)
        self.assertIn("if (authenticationFailure)", flow)
        self.assertIn("[self reloadPatchesWithCompletion:", flow)
        self.assertIn('wq_alert(self, WQVerbatim(@"Done")', flow)
        self.assertIn(
            "The package was installed successfully. You can open it from Installed.",
            flow,
        )
        self.assertNotIn('@"Validate Patch"', flow)
        self.assertLess(
            flow.index("if (authenticationFailure)"),
            flow.index(
                "failed to remove rejected imported package",
                flow.index("if (authenticationFailure)"),
            ),
        )

        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        self.assertIn("@objc(inspectPatchWithPath:error:)", patch)
        self.assertIn('case .corruptedPackage: return "The patch package is corrupted."', patch)
        self.assertIn('case .invalidPassword: return "The password is incorrect."', patch)

    def test_patch_rule_replacement_uses_rule_bound_transactions(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        runtime_tests = (ROOT / "tests" / "WQPatchTests.swift").read_text(encoding="utf-8")
        self.assertIn('@"Patch Files"', main)
        self.assertIn("WQPatchRulesViewController", main)
        self.assertIn("applyPatchRuleWithPath", main)
        self.assertIn("restorePatchRuleWithPath", main)
        self.assertIn("wq_patch_application_containers(@[bundleID]", main)
        self.assertIn("sourceRuleID: sourceRuleID", patch)
        self.assertIn("static func applyRule(", patch)
        self.assertIn("static func restoreRule(", patch)
        self.assertIn("static func inspectRuleOperation(", patch)
        self.assertIn("sourceRuleID", patch)
        self.assertIn("privateWorkspaceUnavailable", patch)
        self.assertIn("testIndividualRuleTransactions", runtime_tests)
        self.assertIn("testIndividualRuleFailuresAndRecovery", runtime_tests)
        self.assertIn("testConcurrentRuleApply", runtime_tests)
        self.assertIn("testRuleInspectionPrivacyBoundary", runtime_tests)

    def test_patch_ui_uses_validated_groups_and_real_operation_previews(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        access = (ROOT / "WQAccess.m").read_text(encoding="utf-8")
        runtime_tests = (ROOT / "tests" / "WQPatchTests.swift").read_text(encoding="utf-8")
        self.assertIn("wq_patch_app_group_container_for_identifier", main)
        self.assertIn("wq_group_id_for_container(path)", main)
        self.assertIn("wq_grant(path)", main)
        self.assertIn("wq_container_label(path)", main)
        self.assertIn("previewPatchWithPath:path", main)
        self.assertIn("restorePreviewWithPath:path", main)
        self.assertIn("previewToken:previewToken ?: @\"\"", main)
        self.assertIn("@objc(applyPatchWithPath:containers:password:previewToken:error:)", patch)
        self.assertIn("expectedPreviewToken: previewToken", patch)
        self.assertIn("migrateLegacyPackagesWithError", main)
        self.assertIn("adoptLegacy3105Transaction", patch)
        self.assertIn("appGroupMarker", patch)
        self.assertIn('target[@"classification"] isEqualToString:@"conflict"', main)
        self.assertIn("wq_patch_status_can_restore(_status)", main)
        self.assertIn("allowChangedTargets:allowChangedTargets", main)
        self.assertIn("allowChangedTargets: allowChangedTargets", patch)
        self.assertIn("restorePatchWithPath:containers:password:previewToken:allowChangedTargets:error:", patch)
        self.assertIn("restorePreviewWithPath:containers:password:allowChangedTargets:error:", patch)
        self.assertIn("currentRestorePreviewReceipt", patch)
        self.assertIn("expectedCurrentIdentity", patch)
        self.assertIn("transactionDirectoryIdentity", patch)
        grant_probe = access[
            access.index("static BOOL wq_grant_opens"):
            access.index("static BOOL wq_grant_unchecked", access.index("static BOOL wq_grant_opens"))
        ]
        self.assertIn("return NO;", grant_probe)
        self.assertIn('@"identified"', main)
        self.assertIn('@"resolved"', main)
        self.assertIn('@"readable"', main)
        self.assertIn('@"writable"', main)
        self.assertIn('@"write_verified"', main)
        self.assertIn("openat(directoryFD, probeName.fileSystemRepresentation", main)
        self.assertIn("unlinkat(directoryFD, probeName.fileSystemRepresentation, 0)", main)
        self.assertIn("(accessError == EACCES || accessError == EPERM)", main)
        self.assertIn("(writeError == EACCES || writeError == EPERM)", main)
        self.assertIn("directory_unavailable", main)
        self.assertIn("read_only", main)
        self.assertIn("write_denied", main)
        self.assertIn('"replace_file"', patch)
        self.assertIn('"new_file"', patch)
        self.assertIn('"requiresChangedConfirmation"', patch)
        for test_name in (
            "testAppGroupPatchTargets",
            "testBundleIdentifiersResolveSingleAndMultiBundlePackages",
            "testOriginal3105MigrationPreservesSourcesAndRestores",
            "testOriginal3105MigrationRejectsInvalidBackup",
            "testOriginal3105PreparedJournalRecovers",
            "testLegacyMigrationInterruptionPreservesStagingAndSources",
            "testLegacyMigrationRecoversAbandonedStagingAndPreservesOriginals",
            "testApplyPreviewClassifiesDestinations",
            "testApplyRejectsStalePreview",
            "testMultiBundleApplyAndRestore",
            "testRestoreRequiresCompleteDistinctBundleRoots",
            "testRestorePreviewAllowsModifiedTargetsWithValidBackups",
            "testRestorePreviewRejectsChangedPatchCreatedFile",
            "testRestorePreviewRejectsMissingBackups",
            "testRestoreRejectsStalePreviewAndPreservesChanges",
            "testRestoreRejectsChangedJournalAfterPreview",
            "testRestoreRejectsChangedBackupAfterPreview",
            "testRestoreRechecksTargetsBeforeReplacement",
            "testRestorePreviewTokenReplayAfterRollbackRejected",
            "testModifiedRestoreRollbackPreservesCurrentFiles",
            "testInterruptedModifiedRestoreRecoversSafely",
            "testFinalReplaceSubstitutionPreservesExternalContent",
            "testQuarantineDirectorySyncFailureRestoresOriginal",
            "testQuarantineEntrySubstitutionIsPreserved",
            "testApplyPreviewTokenRejectsDifferentRootWithIdenticalContent",
            "testPreviewTokenReuseAfterSuccessRejected",
            "testForgedOrAlteredPreviewTokenRejected",
            "testMultiTargetRestorePartialFailurePreservesExternalChange",
            "testLegacyAdoptionRejectsResurrectionAfterLaterRestore",
        ):
            self.assertIn(test_name, runtime_tests)

    def test_apps_repreviews_stale_apply_before_a_single_retry(self):
        apps = (ROOT / "WQApps.m").read_text(encoding="utf-8")
        start = apps.index("- (void)presentPatchApplyConfirmationForURL:")
        end = apps.index("- (void)documentPicker:", start)
        flow = apps[start:end]
        preview = flow.index("previewPatchWithPath:url.path")
        confirmation = flow.index('wq_alert_controller(\n                @"Files to Replace"')
        apply = flow.index("applyPatchWithPath:url.path")
        stale = flow.index("error.code == 15")
        retry = flow.index("staleRetries:staleRetries + 1")
        self.assertLess(preview, confirmation)
        self.assertLess(confirmation, apply)
        self.assertLess(apply, stale)
        self.assertLess(stale, retry)
        self.assertIn("staleRetries == 0", flow)
        self.assertIn('wq_alert_action(@"Cancel"', flow)
        self.assertIn('wq_alert_action(@"Apply"', flow)
        self.assertIn("previewToken:previewToken", flow)
        self.assertIn("Patch Operation Failed", flow)
        self.assertIn("WQVerbatim(error.localizedDescription ?: @\"Unknown error\")", flow)
        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        self.assertIn(
            "@objc(prepareRestorePreviewWithPath:containers:password:allowChangedTargets:error:)",
            patch,
        )
        self.assertIn("try adoptOriginal3105Transaction(project: project, roots: roots)", patch)

    def test_patch_operation_done_action_uses_weak_controller_capture(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        start = main.index("- (void)completeSuccess:(BOOL)success detail:(NSString *)detail retryAction:")
        end = main.index("- (void)completeSuccess:(BOOL)success detail:(NSString *)detail\n", start)
        flow = main[start:end]
        self.assertIn("__weak typeof(self) weakSelf = self;", flow)
        self.assertIn("typeof(self) strongSelf = weakSelf;", flow)
        self.assertIn("strongSelf->_retryAction = nil;", flow)
        self.assertNotIn("self->_retryAction", flow)

    def test_apps_restore_requires_preview_confirmation_and_bound_token(self):
        apps = (ROOT / "WQApps.m").read_text(encoding="utf-8")
        start = apps.index("- (void)presentPatchRestoreConfirmationForURL:")
        end = apps.index("- (void)documentPicker:", start)
        flow = apps[start:end]
        preview = flow.index("prepareRestorePreviewWithPath:url.path")
        confirmation = flow.index('wq_alert_controller(\n                @"Restore Patch"')
        restore = flow.index("restorePatchWithPath:url.path")
        stale = flow.index("error.code == 15")
        refresh = flow.index("staleRetries:staleRetries + 1")
        self.assertLess(preview, confirmation)
        self.assertLess(confirmation, restore)
        self.assertLess(restore, stale)
        self.assertLess(stale, refresh)
        self.assertIn("previewToken:previewToken", flow)
        self.assertIn("allowChangedTargets:allowChangedTargets", flow)
        self.assertIn("staleRetries == 0", flow)
        self.assertIn('wq_alert_action(@"Cancel"', flow)
        self.assertIn('@"Restore Anyway"', flow)
        self.assertIn("Patch Operation Failed", flow)

    def test_apps_restore_resolves_every_bundle_root_before_preview(self):
        apps = (ROOT / "WQApps.m").read_text(encoding="utf-8")
        root_check_start = apps.index("static BOOL wq_patch_restore_root_identity(")
        start = apps.index("static NSDictionary<NSString *, NSString *> *wq_patch_restore_containers(")
        end = apps.index("- (void)presentPatchApplyConfirmationForURL:", start)
        root_checks = apps[root_check_start:end]
        resolver = apps[start:end]
        self.assertIn("WQAppsSupportBundleIDValid(bundleID)", resolver)
        self.assertIn("WQAppsSupportIsGroupID(bundleID)", resolver)
        self.assertIn("wq_grant(path)", root_checks)
        self.assertIn("O_NOFOLLOW", root_checks)
        self.assertIn("wq_group_id_for_container(path)", root_checks)
        self.assertIn("wq_bundle_id_for_container(path)", root_checks)
        self.assertIn("resolvedIdentity.st_ino != identity.st_ino", resolver)
        self.assertIn("rootOwners[identityKey]", resolver)
        self.assertIn("More than one accessible container matches", resolver)

        flow_start = apps.index("- (void)presentPatchRestoreConfirmationForURL:")
        flow_end = apps.index("- (void)documentPicker:", flow_start)
        flow = apps[flow_start:flow_end]
        identifiers = flow.index("bundleIdentifiersForPatchWithPath:url.path")
        resolve = flow.index("wq_patch_restore_containers(bundleIDs, app, &rootFailure)")
        preview = flow.index("prepareRestorePreviewWithPath:url.path")
        restore = flow.index("restorePatchWithPath:url.path")
        self.assertLess(identifiers, resolve)
        self.assertLess(resolve, preview)
        self.assertLess(preview, restore)
        self.assertIn("containers:containers", flow)
        self.assertIn("selectedApp.bundleID", resolver)
        self.assertIn("[bundleIDs containsObject:selectedApp.bundleID]", resolver)

    def test_scan_ui_runner_builds_swift_bridge_and_links_required_frameworks(self):
        runner = (ROOT / "tests" / "run_scan_ui_tests.sh").read_text(encoding="utf-8")
        self.assertIn("xcrun --sdk iphonesimulator swiftc", runner)
        self.assertIn("-import-objc-header WQShortcuts.h", runner)
        self.assertIn("-emit-objc-header-path \"$OUT/WQFiles-Swift.h\"", runner)
        self.assertIn("-c WQShortcuts.swift WQPatch.swift WallpaperLabModels.swift SecureZIPArchive.swift", runner)
        self.assertIn("WallpaperLabService.swift WallpaperInstaller.swift WQWallpaperLabManager.swift", runner)
        self.assertIn("-include \"$OUT/WQFiles-Swift.h\"", runner)
        self.assertIn("\"$SWIFT_OBJECT\"", runner)
        self.assertIn("-framework CryptoKit", runner)
        self.assertIn("-framework Security", runner)
        self.assertIn("-weak_framework AppIntents", runner)
        self.assertIn('[[ -s "$OUT/WQFiles-Swift.h" ]]', runner)
        self.assertIn('[[ -x "$APP/WQScanUITests" ]]', runner)

    def test_wallpaperlab_ui_calls_real_services_with_exclusion(self):
        main = (ROOT / "main.m").read_text(encoding="utf-8")
        for call in (
            "WQWallpaperLabManager importPackageAtPath",
            "WQWallpaperLabManager installPackageAtPath",
            "WQWallpaperLabManager deletePackageAtPath",
            "WQWallpaperLabManager restoreReceiptWithID",
            "WQWallpaperLabManager resetCustomDescriptorsWithError",
        ):
            self.assertIn(call, main)
        self.assertIn("BOOL _operationInProgress", main)
        self.assertIn("if (_operationInProgress) return;", main)
        self.assertIn("setBusy:YES message:", main)
        self.assertIn("setBusy:NO message:nil", main)

        service = (ROOT / "WallpaperLabService.swift").read_text(encoding="utf-8")
        installer = (ROOT / "WallpaperInstaller.swift").read_text(encoding="utf-8")
        self.assertIn("flock(fileDescriptor, LOCK_EX)", service)
        self.assertIn("errno == EINTR", service)
        self.assertIn("try reportUnlocked(", service)
        self.assertIn("O_NOFOLLOW", service)
        self.assertIn("savedReceipt == receipt", installer)
        self.assertIn("installedDescriptor", installer)

    def test_apple_workflow_runs_clean_checkout_validation_without_distribution(self):
        workflow = (ROOT / ".github" / "workflows" / "build.yml").read_text(encoding="utf-8")
        self.assertIn("runs-on: macos-15", workflow)
        self.assertIn('DEVELOPER_DIR="$(xcode-select -p)"', workflow)
        self.assertIn("not a full Xcode installation", workflow)
        self.assertNotIn("/Applications/Xcode.app", workflow)
        self.assertEqual(workflow.count("bash tests/run_all_tests.sh"), 1)
        ordered_steps = (
            "Checkout clean source",
            "Verify clean-checkout dependencies",
            "Compile strict WQPatch Swift tests",
            "Run focused Restore race regressions",
            "Run full WQPatch Swift suite",
            "Run Apple regression suites",
            "Run Python tests",
            "Run browser UI regressions",
            "Compile wallpaper ZIP dependency",
            "Compile and run WallpaperLab tests",
            "Build iOS IPA",
            "Upload iOS IPA",
        )
        positions = [workflow.index(step) for step in ordered_steps]
        self.assertEqual(positions, sorted(positions))
        build_step_start = workflow.index("      - name: Build iOS IPA")
        upload_step_start = workflow.index("      - name: Upload iOS IPA")
        build_step = workflow[build_step_start:upload_step_start]
        self.assertIn('WQ_SKIP_PREFLIGHT: "1"', build_step)
        self.assertIn('WQ_VALIDATE_ONLY: "0"', build_step)
        self.assertIn("run: bash build.sh", build_step)
        upload_step = workflow[upload_step_start:]
        self.assertIn("uses: actions/upload-artifact@v4", upload_step)
        self.assertIn("name: WQ-Files-IPA", upload_step)
        self.assertIn("path: WQ Files 3105.ipa", upload_step)
        self.assertIn("if-no-files-found: error", upload_step)
        self.assertIn("retention-days: 14", upload_step)
        self.assertIn("actions/setup-python@v5", workflow)
        self.assertIn('python-version: "3.12"', workflow)
        self.assertNotIn("WQ_VALIDATION_APP_PATH", workflow)
        for forbidden in (
            "IOS_CERTIFICATE_P12_BASE64",
            "IOS_PROVISIONING_PROFILE_BASE64",
            "WQ_CODESIGN_IDENTITY",
            "WQ_PROVISIONING_PROFILE_PATH",
            "WQ-Files-3105-IPA",
            "codesign",
        ):
            self.assertNotIn(forbidden, workflow)
        for required in (
            "WQWallpaperLabManager.swift",
            "WallpaperLabModels.swift",
            "WallpaperLabService.swift",
            "WallpaperInstaller.swift",
            "exploit/wallpaper_zip.c",
            "exploit/wallpaper_zip.h",
            "tests/WallpaperLabTests.swift",
            "wallpaper_zip_extract_entry",
            "WQFiles-Swift.h",
        ):
            self.assertIn(required, workflow)
        self.assertIn("pull_request:", workflow)
        build = (ROOT / "build.sh").read_text(encoding="utf-8")
        self.assertIn("scripts/prepare_signing_entitlements.py", build)
        self.assertIn("WQ_SIGNING_CERTIFICATE_PATH", build)

    def test_clean_checkout_has_required_wallpaper_sources_and_separate_tests(self):
        app_sources = (
            "WQWallpaperLabManager.swift",
            "WallpaperLabModels.swift",
            "WallpaperLabService.swift",
            "WallpaperInstaller.swift",
            "SecureZIPArchive.swift",
            "exploit/wallpaper_zip.c",
        )
        build = (ROOT / "build.sh").read_text(encoding="utf-8")
        runner = (ROOT / "tests" / "run_all_tests.sh").read_text(encoding="utf-8")
        for source in app_sources:
            path = ROOT / source
            with self.subTest(source=source):
                self.assertTrue(path.is_file())
                self.assertGreater(path.stat().st_size, 0)
                self.assertIn(source, build)
                self.assertIn(source, runner)

        c_header_path = ROOT / "exploit" / "wallpaper_zip.h"
        self.assertTrue(c_header_path.is_file())
        self.assertGreater(c_header_path.stat().st_size, 0)
        wallpaper_tests = ROOT / "tests" / "WallpaperLabTests.swift"
        self.assertTrue(wallpaper_tests.is_file())
        self.assertGreater(wallpaper_tests.stat().st_size, 0)
        self.assertIn("tests/WallpaperLabTests.swift", runner)
        self.assertNotIn("tests/WallpaperLabTests.swift", build)
        archive = (ROOT / "SecureZIPArchive.swift").read_text(encoding="utf-8")
        c_source = (ROOT / "exploit" / "wallpaper_zip.c").read_text(encoding="utf-8")
        c_header = (ROOT / "exploit" / "wallpaper_zip.h").read_text(encoding="utf-8")
        self.assertIn('@_silgen_name("wallpaper_zip_extract_entry")', archive)
        self.assertIn('#include "wallpaper_zip.h"', c_source)
        self.assertIn("int wallpaper_zip_extract_entry(", c_source)
        self.assertIn("int wallpaper_zip_extract_entry(", c_header)

    def test_application_build_includes_integrated_swift_and_c_sources(self):
        build = (ROOT / "build.sh").read_text(encoding="utf-8")
        tests = (ROOT / "tests" / "run_all_tests.sh").read_text(encoding="utf-8")
        for source in (
            "WQPatch.swift",
            "WallpaperLabModels.swift",
            "SecureZIPArchive.swift",
            "WallpaperLabService.swift",
            "WallpaperInstaller.swift",
            "WQWallpaperLabManager.swift",
            "exploit/wallpaper_zip.c",
        ):
            with self.subTest(source=source):
                self.assertIn(source, build)
                self.assertIn(source, tests)
        self.assertIn("WQShortcuts.h", build)
        self.assertIn("-include \"$OUT/WQFiles-Swift.h\"", build)

    def test_3105pass_requires_the_real_protected_3105_codec(self):
        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        self.assertIn("validateImportExtension", patch)
        self.assertIn("fileExtension == \"3105pass\"", patch)
        self.assertIn("!summary.isPasswordProtected", patch)
        self.assertIn("destinationExtension = summary.isPasswordProtected ? \"3105pass\" : \"3105\"", patch)
        self.assertIn('["3105", "3105pass"].contains(file.pathExtension.lowercased())', patch)

    def test_workspace_snapshot_updates_file_digests(self):
        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        runtime_tests = (ROOT / "tests" / "WQPatchTests.swift").read_text(encoding="utf-8")
        self.assertIn("var fileDigests: [String: Data]?", patch)
        self.assertIn("synchronizedManifest.fileDigests", patch)
        self.assertIn("workspace synchronization persists digests", runtime_tests)

    def test_patch_restore_rejects_incomplete_or_corrupt_journals(self):
        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        runtime_tests = (ROOT / "tests" / "WQPatchTests.swift").read_text(encoding="utf-8")
        self.assertIn("static func validatedActiveReceipt(", patch)
        self.assertIn("try validatedActiveReceiptLocked(", patch)
        self.assertIn("private static func activeJournal(", patch)
        self.assertIn("try validatedActiveReceiptLocked(", patch)
        self.assertIn("testValidatedJournalInspection()", runtime_tests)
        self.assertIn("corrupt journal is not treated as an absent patch", runtime_tests)
        self.assertIn("missing journal in a transaction directory requires recovery", runtime_tests)
        self.assertIn("case multipleBundlesUnsupported", patch)
        self.assertIn("testMultiBundleApplyAndRestore()", runtime_tests)
        self.assertIn("testMultiBundleRollbackAndFingerprintValidation()", runtime_tests)
        self.assertIn("testMultiBundleInterruptedApplyRecovery()", runtime_tests)
        self.assertIn("containerFingerprints: [String: Data]?", patch)

    def test_directory_only_transactions_have_recoverable_journal_targets(self):
        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        runtime_tests = (ROOT / "tests" / "WQPatchTests.swift").read_text(encoding="utf-8")
        self.assertIn("declaredDirectoryTargets", patch)
        self.assertIn("validateJournalContents", patch)
        self.assertIn("directoryExists(relativePath:", patch)
        self.assertIn("testDirectoriesOnlyApplyRestoreAndInspect()", runtime_tests)
        self.assertIn("testDirectoryApplyRecoversAfterInterruption()", runtime_tests)
        self.assertIn("testDirectoryRestorePreservesUnexpectedContent()", runtime_tests)
        self.assertIn("testDirectoryTargetsRejectTraversalAndSymlinks()", runtime_tests)
        self.assertIn("testTamperedDirectoryJournalCannotEscapeBundle()", runtime_tests)
        self.assertIn("testEmptyDirectoryJournalWithoutTargetsRequiresRecovery()", runtime_tests)

    def test_journal_v5_authenticates_directory_ownership(self):
        patch = (ROOT / "WQPatch.swift").read_text(encoding="utf-8")
        runtime_tests = (ROOT / "tests" / "WQPatchTests.swift").read_text(encoding="utf-8")
        runner = (ROOT / "tests" / "run_all_tests.sh").read_text(encoding="utf-8")
        self.assertIn("private static let schemaVersion = 5", patch)
        self.assertIn("journalIntegrityTag(for: journal, key: readJournalIntegrityKey())", patch)
        self.assertIn("func readJournalIntegrityKey() throws -> Data", patch)
        self.assertIn("func ensureJournalIntegrityKeyExists() throws", patch)
        self.assertIn("maximumJournalBytes", patch)
        self.assertIn("pendingDirectoryTarget", patch)
        self.assertIn("isValidJournalIntegrityTag(storedTag, for: journal)", patch)
        self.assertIn("journal.createdDirectoryIdentities", patch)
        self.assertIn("legacy_unverified", patch)
        self.assertIn("testJournalIntegrityRejectsTampering()", runtime_tests)
        self.assertIn("testTamperedJournalRollbackPreservesFilesystem()", runtime_tests)
        self.assertIn("testSchemaTwoJournalRestore()", runtime_tests)
        self.assertIn("testSchemaThreeJournalRestore()", runtime_tests)
        self.assertIn("testSchemaFourJournalRestore()", runtime_tests)
        self.assertIn("testDirectoryCreationRacePreservesForeignDirectory()", runtime_tests)
        self.assertIn("testDirectorySubstitutionPreservesForeignDirectory()", runtime_tests)
        self.assertIn("testDirectoryRemovalRacePreservesReplacement()", runtime_tests)
        self.assertIn("testDirectoryRestoreRecoversAfterQuarantineInterruption()", runtime_tests)
        self.assertIn("testDirectoryMkdirInterruptionPreservesUnownedDirectory()", runtime_tests)
        self.assertIn("testJournalKeyLossRequiresRecoveryWithoutMutation()", runtime_tests)
        self.assertIn("testJournalSizeAndStructureLimits()", runtime_tests)
        self.assertIn(
            "renameatx_np(parentFD, leafName, parentFD, quarantine, UInt32(RENAME_EXCL))",
            patch,
        )
        self.assertIn(
            "renameatx_np(parentFD, quarantine, parentFD, original, UInt32(RENAME_EXCL))",
            patch,
        )
        self.assertIn("quarantineName(for: entry.identity)", patch)
        self.assertIn(
            "swiftc -parse-as-library -D WQPATCH_TESTING -swift-version 5 -warnings-as-errors",
            runner,
        )

    def test_apps_manager_backups_are_imported_as_zip(self):
        # Import as Backup's picker offers ZIPs; an .adbk is one (issue #19).
        with (ROOT / "Info.plist").open("rb") as plist_file:
            info = plistlib.load(plist_file)
        adbk = [t for t in info.get("UTImportedTypeDeclarations", [])
                if "adbk" in t.get("UTTypeTagSpecification", {}).get("public.filename-extension", [])]
        self.assertEqual(len(adbk), 1)
        self.assertIn("public.zip-archive", adbk[0]["UTTypeConformsTo"])


class LocalizationIntegrityTests(unittest.TestCase):
    # Read-only and deterministic: parses every *.lproj/Localizable.strings
    # as text. Guards against the lossy-encoding corruption that replaced
    # accented/CJK characters with "?" in the es and zh-Hans patch strings.
    ENTRY = re.compile(r'^"((?:[^"\\]|\\.)*)"\s*=\s*"((?:[^"\\]|\\.)*)";$')
    # (locale directory, key) pairs whose value legitimately ends in "?"
    # although the English key does not: the German translation of the
    # "Find My" label is phrased as a question ("Wo ist?").
    TRAILING_QUESTION_ALLOWLIST = {("de.lproj", "Find My")}

    def _entries(self, path):
        entries = []
        for number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            stripped = line.strip()
            if not stripped or stripped.startswith("/*"):
                continue
            match = self.ENTRY.match(stripped)
            self.assertIsNotNone(
                match, f"{path.parent.name}:{number}: unparseable .strings line: {line!r}"
            )
            entries.append((match.group(1), match.group(2)))
        return entries

    def test_localizable_strings_integrity(self):
        english = self._entries(ROOT / "en.lproj" / "Localizable.strings")
        english_keys = [key for key, _ in english]
        self.assertEqual(
            len(english_keys), len(set(english_keys)), "en.lproj has duplicate keys"
        )
        locale_dirs = sorted(ROOT.glob("*.lproj"))
        self.assertIn(ROOT / "en.lproj", locale_dirs)
        for locale_dir in locale_dirs:
            with self.subTest(locale=locale_dir.name):
                entries = self._entries(locale_dir / "Localizable.strings")
                keys = [key for key, _ in entries]
                self.assertEqual(
                    len(keys), len(set(keys)), f"{locale_dir.name} has duplicate keys"
                )
                self.assertEqual(
                    set(keys),
                    set(english_keys),
                    f"{locale_dir.name} keys differ from en.lproj: "
                    f"missing={sorted(set(english_keys) - set(keys))[:5]} "
                    f"extra={sorted(set(keys) - set(english_keys))[:5]}",
                )
                for key, value in entries:
                    self.assertFalse(
                        "?" in value and not value.strip("? \t"),
                        f"{locale_dir.name}: value for {key!r} is only '?' "
                        "(lossy encoding corruption)",
                    )
                    self.assertNotIn(
                        "??",
                        value,
                        f"{locale_dir.name}: value for {key!r} contains a run of '?' "
                        "(lossy encoding corruption)",
                    )
                    self.assertIsNone(
                        re.search(r"[^\W\d_]\?[^\W\d_]", value, re.UNICODE),
                        f"{locale_dir.name}: value for {key!r} has '?' embedded "
                        f"inside a word: {value!r}",
                    )
                    if (
                        value.rstrip().endswith("?")
                        and not key.rstrip().endswith("?")
                        and (locale_dir.name, key) not in self.TRAILING_QUESTION_ALLOWLIST
                    ):
                        self.fail(
                            f"{locale_dir.name}: value for {key!r} ends in '?' "
                            f"the key does not have: {value!r}"
                        )


@unittest.skipUnless(sys.platform == "darwin", "Apple build-tool fixtures require macOS")
class StagedBuildTests(unittest.TestCase):
    BUILD_SOURCES = (
        "build.sh", "Info.plist", "entitlements.plist", "WQShortcuts.swift",
        "scripts/prepare_signing_entitlements.py",
        "WQPatch.swift", "WallpaperLabModels.swift", "SecureZIPArchive.swift",
        "WallpaperLabService.swift", "WallpaperInstaller.swift",
        "WQWallpaperLabManager.swift", "WQShortcuts.h", "WQAccess.h",
        "WQLaunchServices.h",
    )

    def _fake_environment(self, directory: Path):
        fake_bin = directory / "bin"
        fake_bin.mkdir()
        fake_sdk = directory / "sdk"
        fake_sdk.mkdir()
        for name, content in {
            "xcrun": FAKE_XCRUN,
            "codesign": FAKE_CODESIGN,
            "zip": FAKE_ZIP,
            "unzip": FAKE_UNZIP,
        }.items():
            path = fake_bin / name
            path.write_text(content, encoding="utf-8")
            path.chmod(path.stat().st_mode | stat.S_IXUSR)
        environment = os.environ.copy()
        environment["PATH"] = f"{fake_bin}:{environment['PATH']}"
        environment["FAKE_SDK"] = str(fake_sdk)
        environment["WQ_SKIP_PREFLIGHT"] = "1"
        return environment

    def test_default_output_stays_in_project(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            for name in self.BUILD_SOURCES:
                target = project / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / name, target)
            shutil.copytree(ROOT / "exploit", project / "exploit")
            (project / "icons").mkdir()
            for name in ("AppIcon1024.png", "AppIcon1024-dark.png", "AppIcon1024-tinted.png"):
                (project / "icons" / name).write_bytes(b"fixture icon")
            environment = self._fake_environment(root)
            environment.pop("WQFILES_FINAL_IPA", None)
            result = subprocess.run(
                ["bash", str(project / "build.sh")], cwd=project, env=environment,
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((project / "WQ Files 3105.ipa").is_file())
            self.assertFalse((root / "WQ Files 3105.ipa").exists())

    def test_validation_only_retains_validated_app_without_creating_ipa(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = self._project_copy(root, self.MARKER_RUNNER)
            app_path = root / "validation" / "WQFiles.app"
            environment = self._fake_environment(root)
            environment["WQ_VALIDATE_ONLY"] = "1"
            environment["WQ_VALIDATION_APP_PATH"] = str(app_path)
            result = subprocess.run(
                ["bash", str(project / "build.sh")], cwd=project, env=environment,
                text=True, capture_output=True, check=False, timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((app_path / "WQFiles").is_file())
            self.assertTrue((app_path / "Info.plist").is_file())
            self.assertIn("IPA packaging skipped", result.stdout)
            self.assertFalse(list(project.glob("*.ipa")))
            self.assertFalse(list(project.glob(".WQFiles.ipa.*")))

    def test_partial_signing_configuration_fails_without_creating_ipa(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = self._project_copy(root, self.MARKER_RUNNER)
            (root / "output").mkdir()
            ipa_path = root / "output" / "WQFiles.ipa"
            environment = self._fake_environment(root)
            environment["WQ_CODESIGN_IDENTITY"] = "fixture-identity"
            environment["WQFILES_FINAL_IPA"] = str(ipa_path)
            result = subprocess.run(
                ["bash", str(project / "build.sh")], cwd=project, env=environment,
                text=True, capture_output=True, check=False, timeout=120,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("certificate signing requires", result.stderr)
            self.assertFalse(ipa_path.exists())
            self.assertFalse(list((root / "output").glob(".WQFiles.ipa.*")))

    def _project_copy(self, root: Path, runner: str | None, executable: bool = True) -> Path:
        project = root / "project"
        project.mkdir()
        for name in self.BUILD_SOURCES:
            target = project / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        shutil.copytree(ROOT / "exploit", project / "exploit")
        (project / "icons").mkdir()
        for name in ("AppIcon1024.png", "AppIcon1024-dark.png", "AppIcon1024-tinted.png"):
            (project / "icons" / name).write_bytes(b"fixture icon")
        (project / "tests").mkdir()
        if runner is not None:
            path = project / "tests" / "run_all_tests.sh"
            path.write_text(runner, encoding="utf-8")
            mode = path.stat().st_mode
            path.chmod(mode | stat.S_IXUSR if executable else mode & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        return project

    def _run_preflight_case(self, runner, executable=True, skip=False):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        project = self._project_copy(root, runner, executable)
        environment = self._fake_environment(root)
        environment.pop("WQFILES_FINAL_IPA", None)
        environment["WQ_VALIDATE_ONLY"] = "1"
        environment["WQ_VALIDATION_APP_PATH"] = str(
            project / ".work" / "build" / "WQFiles.app"
        )
        if skip:
            environment["WQ_SKIP_PREFLIGHT"] = "1"
        else:
            environment.pop("WQ_SKIP_PREFLIGHT", None)
        environment["PREFLIGHT_MARKER"] = str(root / "preflight-ran")
        result = subprocess.run(
            ["bash", str(project / "build.sh")], cwd=project, env=environment,
            text=True, capture_output=True, check=False, timeout=120,
        )
        return result, project, root / "preflight-ran"

    def _assert_validation_only_outputs(self, project: Path, app_expected: bool) -> None:
        app_executable = project / ".work" / "build" / "WQFiles.app" / "WQFiles"
        self.assertEqual(app_executable.is_file(), app_expected)
        self.assertFalse(list(project.glob("*.ipa")))
        self.assertFalse(list(project.glob(".WQFiles.ipa.*")))

    MARKER_RUNNER = '#!/usr/bin/env bash\ntouch "$PREFLIGHT_MARKER"\n'

    def test_missing_preflight_runner_fails_closed(self):
        result, project, marker = self._run_preflight_case(None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("preflight runner missing", result.stderr)
        self._assert_validation_only_outputs(project, app_expected=False)

    def test_non_executable_preflight_runner_still_runs(self):
        result, project, marker = self._run_preflight_case(self.MARKER_RUNNER, executable=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(marker.exists(), "non-executable runner was skipped")
        self._assert_validation_only_outputs(project, app_expected=True)

    def test_executable_preflight_runner_runs(self):
        result, project, marker = self._run_preflight_case(self.MARKER_RUNNER)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(marker.exists())
        self._assert_validation_only_outputs(project, app_expected=True)

    def test_failing_preflight_runner_blocks_build(self):
        result, project, marker = self._run_preflight_case('#!/usr/bin/env bash\nexit 3\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("preflight failed", result.stderr)
        self._assert_validation_only_outputs(project, app_expected=False)

    def test_explicit_skip_bypasses_preflight_with_warning(self):
        for runner in (None, self.MARKER_RUNNER):
            with self.subTest(runner=runner is not None):
                result, project, marker = self._run_preflight_case(runner, skip=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(marker.exists())
                self.assertIn("preflight SKIPPED", result.stderr)
                self._assert_validation_only_outputs(project, app_expected=True)

    def test_compiles_for_the_info_plist_minimum_os(self):
        # Executable policy check: the deployment target build.sh actually
        # passes to clang must equal the documented 15.0 and Info.plist.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            final = root / "out" / "WQFiles.ipa"
            final.parent.mkdir()
            environment = self._fake_environment(root)
            environment["WQFILES_FINAL_IPA"] = str(final)
            environment["FAKE_CLANG_ARGS"] = str(root / "clang-args")
            result = subprocess.run(
                ["bash", str(BUILD)], cwd=ROOT, env=environment,
                text=True, capture_output=True, check=False, timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            arguments = (root / "clang-args").read_text(encoding="utf-8").splitlines()
            with (ROOT / "Info.plist").open("rb") as plist_file:
                minimum = plistlib.load(plist_file)["MinimumOSVersion"]
            self.assertEqual(minimum, "15.0")
            targets = [a for a in arguments if a.startswith("-miphoneos-version-min=")]
            self.assertEqual(targets, ["-miphoneos-version-min=15.0"])
            include_index = arguments.index("-include")
            self.assertTrue(arguments[include_index + 1].endswith("/WQFiles-Swift.h"))

    def test_success_publishes_only_a_validated_zip(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            final = root / "release" / "WQFiles.ipa"
            final.parent.mkdir()
            final.write_bytes(b"previous release")
            environment = self._fake_environment(root)
            environment["WQFILES_FINAL_IPA"] = str(final)
            result = subprocess.run(
                ["bash", str(BUILD)], cwd=ROOT, env=environment,
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotEqual(final.read_bytes(), b"previous release")
            with zipfile.ZipFile(final) as archive:
                self.assertIsNone(archive.testzip())
                self.assertIn("Payload/WQFiles.app/WQFiles", archive.namelist())
                self.assertIn("Payload/WQFiles.app/Info.plist", archive.namelist())
                self.assertIn("Payload/WQFiles.app/Assets.car", archive.namelist())
                # Every version's notes ship in the app (Settings → Release Notes).
                notes = sorted(path.name for path in ROOT.glob("RELEASE_NOTES_*.md"))
                self.assertTrue(notes)
                for name in notes:
                    self.assertIn(f"Payload/WQFiles.app/ReleaseNotes/{name}", archive.namelist())
                info = plistlib.loads(archive.read("Payload/WQFiles.app/Info.plist"))
                self.assertEqual(info["CFBundleIcons"]["CFBundlePrimaryIcon"]["CFBundleIconName"], "AppIcon")
                self.assertNotIn("CFBundleIcons~ipad", info)

    def test_zip_failure_preserves_existing_final_ipa_and_cleans_siblings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            final = root / "release" / "WQFiles.ipa"
            final.parent.mkdir()
            original = b"previous release bytes"
            final.write_bytes(original)
            environment = self._fake_environment(root)
            environment["WQFILES_FINAL_IPA"] = str(final)
            environment["FAKE_ZIP_FAIL"] = "1"
            result = subprocess.run(
                ["bash", str(BUILD)], cwd=ROOT, env=environment,
                text=True, capture_output=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(final.read_bytes(), original)
            self.assertEqual(list(final.parent.glob(".WQFiles.ipa.*")), [])
            self.assertEqual(list(final.parent.glob(".WQFiles-build.*")), [])

    def test_missing_signed_app_group_preserves_existing_final_ipa(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            final = root / "release" / "WQFiles.ipa"
            final.parent.mkdir()
            original = b"previous release bytes"
            final.write_bytes(original)
            environment = self._fake_environment(root)
            environment["WQFILES_FINAL_IPA"] = str(final)
            environment["FAKE_DROP_GROUP"] = "1"
            result = subprocess.run(
                ["bash", str(BUILD)], cwd=ROOT, env=environment,
                text=True, capture_output=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(final.read_bytes(), original)

    def _build_with(self, variable):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            final = root / "release" / "WQFiles.ipa"
            final.parent.mkdir()
            environment = self._fake_environment(root)
            environment["WQFILES_FINAL_IPA"] = str(final)
            environment[variable] = "1"
            result = subprocess.run(
                ["bash", str(BUILD)], cwd=ROOT, env=environment,
                text=True, capture_output=True, check=False,
            )
            return result, final.exists()

    def _build_sdk_case(self, **variables):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            final = root / "release" / "WQFiles.ipa"
            final.parent.mkdir()
            environment = self._fake_environment(root)
            environment["WQFILES_FINAL_IPA"] = str(final)
            environment["FAKE_VTOOL_LOG"] = str(root / "vtool.log")
            environment.update(variables)
            result = subprocess.run(
                ["bash", str(BUILD)], cwd=ROOT, env=environment,
                text=True, capture_output=True, check=False, timeout=120,
            )
            log = root / "vtool.log"
            stamps = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
            build = None
            if final.exists():
                with zipfile.ZipFile(final) as archive:
                    build = archive.read("Payload/WQFiles.app/WQFiles.fake-build").decode().split() \
                        if "Payload/WQFiles.app/WQFiles.fake-build" in archive.namelist() else None
            return result, final.exists(), stamps, build

    def test_older_sdk_is_stamped_27_keeping_ios_15(self):
        # Xcode 26 on macOS 26 links with SDK 26.2; iOS 27 would letterbox it
        # on the iPhone Duo's open screen (PR #111).
        result, published, stamps, build = self._build_sdk_case(FAKE_LINKED_SDK="26.2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(published)
        self.assertEqual(len(stamps), 1)
        self.assertIn("-set-build-version ios 15.0 27.1 -replace", stamps[0])
        self.assertEqual(build, ["15.0", "27.1"])
        self.assertIn("stamped SDK 27.1", result.stdout)

    def test_sdk_27_0_is_stamped_too(self):
        # SDK 27.0 still leaves the status bar strip on the Duo's open
        # screen; only 27.1 fills it. Major and minor both count.
        for version in ("27", "27.0", "27.0.1"):
            with self.subTest(version=version):
                result, published, stamps, build = self._build_sdk_case(FAKE_LINKED_SDK=version)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(published)
                self.assertEqual(len(stamps), 1)
                self.assertEqual(build, ["15.0", "27.1"])

    def test_sdk_27_1_and_later_are_left_alone(self):
        for version in ("27.1", "27.1.2", "27.3", "28.0", "100.0"):
            with self.subTest(version=version):
                result, published, stamps, build = self._build_sdk_case(FAKE_LINKED_SDK=version)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(published)
                self.assertEqual(stamps, [])
                self.assertIsNone(build)

    def test_unreadable_linked_sdk_fails_without_an_ipa(self):
        for version in ("unknown", "27.x", "27."):
            with self.subTest(version=version):
                result, published, _, _ = self._build_sdk_case(FAKE_LINKED_SDK=version)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("can't read the SDK the binary is linked with", result.stderr)
                self.assertFalse(published)
        result, published, _, _ = self._build_sdk_case(FAKE_LINKED_SDK="unknown")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("can't read the SDK the binary is linked with", result.stderr)
        self.assertFalse(published)

    def test_failed_stamp_fails_without_an_ipa(self):
        result, published, _, _ = self._build_sdk_case(FAKE_VTOOL_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not stamp SDK 27.1", result.stderr)
        self.assertFalse(published)

    def test_stamp_that_did_not_take_is_caught_by_validation(self):
        result, published, _, _ = self._build_sdk_case(FAKE_VTOOL_IGNORED="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("older than 27.1", result.stderr)
        self.assertFalse(published)

    def test_missing_shortcuts_metadata_fails_the_build(self):
        result, published = self._build_with("FAKE_NO_INTENTS")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Shortcuts metadata", result.stderr + result.stdout)
        self.assertFalse(published)

    def test_missing_swift_module_fails_the_build(self):
        result, published = self._build_with("FAKE_NO_SWIFT_MODULE")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("swiftc wrote no WQFiles module", result.stderr + result.stdout)
        self.assertFalse(published)

    def test_missing_swift_bridge_header_fails_the_build(self):
        result, published = self._build_with("FAKE_NO_SWIFT_HEADER")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("swiftc wrote no Objective-C bridge header", result.stderr + result.stdout)
        self.assertFalse(published)

    def test_shortcuts_metadata_without_the_actions_fails_the_build(self):
        result, published = self._build_with("FAKE_EMPTY_INTENTS")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not list", result.stderr + result.stdout)
        self.assertFalse(published)


if __name__ == "__main__":
    unittest.main()
