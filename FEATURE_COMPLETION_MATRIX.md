# WQ Files 3105 — Feature completion matrix

This matrix describes the current `WQFiles-GitHub` worktree. `IMPLEMENTADO`,
`CONECTADO`, `PROBADO`, and `VALIDADO` are independent evidence states:

- **IMPLEMENTADO**: service or behavior exists in code.
- **CONECTADO**: the application UI calls that implementation.
- **PROBADO**: an identified test ran successfully on a stated platform.
- **VALIDADO**: verified in the actual target environment (Apple toolchain or iOS device).
- **PARCIAL**: code exists but a requested behavior or evidence is incomplete.
- **PENDIENTE**: remaining implementation or target-environment verification.

`Sí` means evidence is present; `No` means it is not established. A test file
being present does not count as a test having run.

## WQPatch and package formats

| Feature | IMPLEMENTADO | CONECTADO | PROBADO | VALIDADO | PARCIAL | PENDIENTE | Source / test evidence / remaining work |
|---|---:|---:|---:|---:|---:|---:|---|
| Public `.3105` codec, versions 1–3, validation and integrity | Sí | Sí | No | No | Sí | Sí | `WQPatch.swift`; runtime cases in `tests/WQPatchTests.swift`; run on macOS and verify historical authentic packages. |
| Protected `3105PATCH`, PBKDF2/AES-GCM and authenticated payload | Sí | Sí | No | No | Sí | Sí | `WQPatch.swift`; wrong-password/tamper cases in `tests/WQPatchTests.swift`; execute Apple runtime tests. |
| `.3105pass` extension policy and duplicate detection | Sí, for protected `3105PATCH` only | Sí | No | No | Sí | Sí | `validateImportExtension` and `containsPackage` now cover `.3105` and `.3105pass`; runtime tests reject public aliases and duplicate protected imports. No original Dialer sample/spec, so other formats remain unsupported. |
| Imported protected package privacy and round-trip | Sí | Sí | Static assertions passed on Windows; Swift cases added, not run | No | Sí | Sí | Private package contents remain encrypted; imports do not receive a Workspace, and the UI hides package metadata and folder navigation when no author Workspace exists. Tests cover no Workspace, protected re-export, apply and restore. The original source registers `.3105`, not `.3105pass`; no authentic Dialer package has been tested. |
| Create public patches from selected files/folders | Sí | Sí | No | No | Sí | Sí | `WQPatch.swift` `createPatch`; Installed UI in `main.m`; runtime creation coverage and Apple compilation remain. |
| Create private/password-protected patches | Sí | Sí | No | No | Sí | Sí | `WQPatch.swift`, `main.m`; encryption applies to the `.3105pass` package. A locally created patch has an editable Workspace stored in the app's Documents area; Workspace files and manifest use iOS complete file protection, not the package password. Runtime authentication tests need macOS execution. |
| Installed package listing and package validity | Sí | Sí | Static check passed on Windows | No | Sí | Sí | `main.m` shows malformed/unsupported `.3105` packages as invalid; a complete package-details view and actual application state are not implemented. |
| Filesystem-backed Installed state and recovery reporting | Sí | Sí | No | No | Sí | Sí | `WQPatchTransaction.inspectInstallation` checks target digests, modes, journal identity, transaction state, bundle mappings, and per-root fingerprints; it now aggregates independently applied rule transactions and detects unjournaled patch content. Installed displays the result. Swift runtime tests were added but not run on this Windows host; iOS validation remains. |
| Inspect files/rules and replace or restore from an individual patch rule | Sí | Sí | Static source checks passed; Swift transaction suite not run | No | Sí | Sí | Installed exposes inspectable rule filenames and manifest destinations, including active journal-only receipts for removed Workspace rules. Apply uses the declared rule ID, bundle ID and relative path; each operation has its own sourceRuleID journal, backup, conditional write and restore path. A Swift regression case now removes a rule file from the Workspace, checks the snapshot, and restores from its journal; it has not been compiled or run. Protected imports without a local Workspace do not expose rules. Apple runtime/UI validation remains. |
| Apply / restore / rollback of one bundle target | Sí | Sí | No | No | Sí | Sí | `WQPatchTransaction`; failure/restart tests in `tests/WQPatchTests.swift`; execute runtime suite and iOS link check. |
| Apply/restore multiple application bundles in one package | Sí | Sí | No | No | Sí | Sí | New schema-v3 journals associate all bundle IDs, fingerprints, file records, backups and created directories with one transaction; schema-v2 multi-bundle journals remain supported. Joint rollback/restore, exact mapping checks, and writable-parent preflight are implemented. Runtime coverage was added for 2/3 bundles, second-target failure, insufficient permissions, interrupted apply, restore rollback, fingerprint mismatch, and concurrency; execute the Swift suite on macOS before claiming PROBADO. |
| Application-only destination resolution (App Groups excluded) | Sí | Sí | No | No | Sí | Sí | New Patch and Installed resolve bundle IDs to application containers and require `wq_grant`; transaction roots are restricted to Application containers on iOS. App Group patch targets are explicitly rejected. Device authorization remains unvalidated. |
| Multi-bundle New Patch and Workspace mapping | Sí | Sí | No | No | Sí | Sí | New Patch accepts additional application bundle IDs and creates matching Workspace roots; files must be added under their corresponding bundle-ID folder. Installed derives the transaction map from the package and resolves every target independently. |
| Workspace-first New Patch form (name, author, Application selection, optional password/private flag) | Sí | Sí | Static assertions passed on Windows | No | Sí | Sí | `main.m` presents a multi-select of resolved Application bundle IDs, validates/requests access for each selected container, then calls `createPatchWithBundleIDs`; `WQPatch.swift` creates the package and per-bundle Workspace roots. `tests/WQPatchTests.swift` covers seeded public, password-protected and private package/Workspace behavior, but the Swift tests and UIKit flow have not run on Apple platforms. |
| Workspace edit, add, remove, export current content | Sí | Sí | No | No | Sí | Sí | `WQPatchWorkspaceStore.snapshot`, `main.m`; runtime coverage now includes files in two bundle roots, edit/add/remove, digest synchronization and export. Execute it on macOS. |
| Workspace manifest digests and old manifest compatibility | Implemented in this pass | Via export/snapshot | Static check passed on Windows | No | Sí | Sí | `WQPatch.swift` updates current-file digests during snapshot and accepts manifests without the new optional field; `tests/WQPatchTests.swift` checks edit/add/delete digests and a legacy manifest; execute Apple runtime test. |
| Standalone workspace project import/export/recovery | Partial | Partial | No | No | Sí | Sí | Workspace is discovered by project ID beside packages; independent project archive/import and recovery UX are not established. |

## Backups and transaction safety

| Feature | IMPLEMENTADO | CONECTADO | PROBADO | VALIDADO | PARCIAL | PENDIENTE | Source / test evidence / remaining work |
|---|---:|---:|---:|---:|---:|---:|---|
| Per-target original backups, digests and atomic replacement | Sí | Sí | No | No | Sí | Sí | `WQPatch.swift`; whole-patch transactions and independent rule operations preserve per-target backups and digests; apply/restore fixtures in `tests/WQPatchTests.swift`; run on macOS. |
| Patch-rule replacement and same-rule restoration | Sí | Sí | Static source checks passed; Swift transaction suite not run | No | Sí | Sí | New operations preserve patch ID, source rule ID, declared bundle/path, backup and journal together. Restoration verifies the same rule record and current replacement digest; changed files, invalid backups and ambiguous journals fail closed. Portable Python tests pass; Apple runtime validation remains. |
| Single-file replacement from a selected document and restore | Sí | Sí | Static assertions passed on Windows; native mutation tests added previously, not run here | No | Sí | Sí | The browser's file-import replacement calls the existing conditional write/back-up path; `Restore to Original Location` maps a stored backup to its original target. A one-file patch also uses the existing transaction apply/restore journal. No second replacement engine was added. |
| Persistent journal, duplicate-apply prevention, locking | Sí | Sí | No | No | Sí | Sí | `WQPatchTransaction` and `SecurePatchFileSystem.withTransactionLock`; verify runtime and interruption recovery on macOS. |
| Strict corrupt/incomplete journal detection before restore | Implemented | Restore path | No | No | Sí | Sí | `validatedActiveReceipt` now locks and checks journal identity, paths, original-backup digests, and interrupted-restore recovery files; missing/corrupt journals fail as recovery-required. Runtime cases added; Apple execution and a user-facing journal inventory/recovery screen remain. |
| Interrupted apply/restore recovery and compensating rollback | Sí | Sí | No | No | Sí | Sí | Recovery and injected-failure tests exist in `tests/WQPatchTests.swift`; not executed in this Windows session. |
| Backup inventory, history and user-facing restore management | Partial | Partial | No | No | Sí | Sí | Transaction records support restore by patch, but a complete backup/history UI and destination selector are not established. |
| Journal schema compatibility | Sí | Sí | No | No | Sí | Sí | New operations write schema v3, retaining v2 multi-bundle fields and adding optional `sourceRuleID` for one-rule transactions. Schema v1 single-bundle and v2 multi-bundle journals remain readable/restorable without guessing bundle ownership; fixtures exist but Apple runtime execution is pending. |
| Independent backups and joint restore for every bundle | Sí | Sí | No | No | Sí | Sí | Each target has its own original backup record under one transaction directory; restore validates all root fingerprints before mutation and rolls every target back together on failure. Runtime tests are added but not run. |

## WallpaperLab / `.tendies`

| Feature | IMPLEMENTADO | CONECTADO | PROBADO | VALIDADO | PARCIAL | PENDIENTE | Source / test evidence / remaining work |
|---|---:|---:|---:|---:|---:|---:|---|
| Secure `.tendies` ZIP inspect, extraction staging, traversal/symlink/size checks | Sí | Sí | No | No | Sí | Sí | `SecureZIPArchive.swift`, `WallpaperLabService.swift`; fixtures in `tests/WallpaperLabTests.swift` require macOS. |
| Staged package list/delete/import | Sí | Sí | Static UI assertions only | No | Sí | Sí | `WQWallpaperLabManager.swift`, `main.m`; run runtime package tests on macOS. |
| PosterBoard layout probe and permission reporting | Sí | Sí | No | No | Sí | Sí | `WallpaperAccessProbe`; actual access requires a signed, authorized iOS device and is not established. |
| Install, receipts, backups, restore, reset, rollback | Sí | Sí | No | No | Sí | Sí | `WallpaperInstaller.swift`, `WallpaperLabService.swift`, UI in `main.m`; execute fixture suite on macOS, then device checks. |
| Reset protects descriptors not owned by validated receipts | Sí | Sí | No | No | Sí | Sí | Receipt-derived cleanup and reset fixture in `tests/WallpaperLabTests.swift`; runtime execution pending. |
| Operation exclusion | Sí, cooperating callers | Sí | Static assertion only | No | Sí | Sí | `NSLock` + `flock` in `WallpaperLabService.swift`; same shared app-support path only. Test contention, interruption and recovery on macOS/device. |
| Real PosterBoard access and installation | Not demonstrated | UI connected to probe/service | No | No | Sí | Sí | Requires compatible device, actual container grant, signing/entitlements and permission tests. Do not treat macOS fixtures as device validation. |

## Interface, localization, and Apple build

| Feature | IMPLEMENTADO | CONECTADO | PROBADO | VALIDADO | PARCIAL | PENDIENTE | Source / test evidence / remaining work |
|---|---:|---:|---:|---:|---:|---:|---|
| Installed/New Patch/New Private Patch UI actions | Sí | Sí | Static assertions passed on Windows | No | Sí | Sí | `main.m`; source-level checks cover fields, multi-select, destination authorization, Workspace action, and per-rule Patch Files actions. Runtime UI and end-to-end flows need simulator/device testing. |
| WallpaperLab progress, mutual exclusion and operation results | Sí | Sí | Static assertions passed on Windows | No | Sí | Sí | `main.m`, `WQWallpaperLabManager.swift`; test asynchronous UI behavior on Apple platform. |
| Localization key parity and critical strings | Sí | Sí | 15 localization tests passed on Windows | Portable tables/tests only | Sí | Sí | All 11 missing strings are now translated in the 44 existing `*.lproj/Localizable.strings` tables. Apple runtime and visual validation remain pending. |
| Swift source inclusion and Objective-C bridge configuration | Sí in build script | Yes in build script | Source inclusion assertions passed | No | Sí | Sí | `build.sh`, `tests/run_all_tests.sh`, `WQShortcuts.h`, generated `WQFiles-Swift.h`; actual compilation/link remains. |
| Apple regression suite and strict iOS link check | Configured | Workflow connected | Python host suite passed; Apple suites not run | No | Yes | Yes | `.github/workflows/build.yml` runs `tests/run_all_tests.sh` before compilation on `macos-15`; requires a GitHub Actions run to validate Apple toolchain behavior. |
| Validation `.app` and optional signed IPA artifact | Implemented | Workflow connected | Workflow/source checks and eight signing-entitlement tests passed; hosted build not run | No | Yes | Yes | Without signing secrets, `build.sh` uses validation-only mode and no IPA is created. With all three signing secrets, the profile/certificate are checked and the IPA artifact uploads only after tests and build succeed. See README for required secrets and Windows steps. |
| Current uncommitted worktree in GitHub Actions | No | No | No | No | No | Sí | `actions/checkout` sees only its triggering ref; transfer the complete worktree to Mac or later authorize publishing the exact revision. |

## Latest test evidence

- Latest Windows portable Python discovery: **71 tests total; 48 passed, 23 skipped, 0 failed**. Skips are not passes.
- Isolated `test_build.py`: **32 tests total; 10 passed, 22 skipped, 0 failed**. The skips in the full discovery include Apple build/toolchain and macOS lifecycle fixtures; `tests/WQPatchTests.swift` is not executed by Python.
- `tests/browser_ui_regressions.py` passed with `PYTHONUTF8=1`; its default-codepage Windows attempt failed to decode `main.m`.
- Historical counts of 39 passed/22 skipped and 60 passed/22 skipped cannot be reconciled without the prior commands or raw logs. The current run is 48 passed/23 skipped/0 failed; no claim is made that coverage was lost or that the previous run passed the current tree.
- The Swift regression case for physical Workspace-file deletion followed by journal-based rule restoration is present but has not been compiled or run.
- No complete `tests/run_all_tests.sh`, Swift/Objective-C Apple compilation, `WQPatchTests.swift` runtime execution, iOS device test, or IPA generation occurred in this Windows environment.

## Next implementation order

1. Run the new Swift transaction suite and Apple compile/link checks; then validate application-container authorization and multi-bundle rollback on an iOS device.
2. Complete Workspace: digest runtime verification, metadata editing, independent project import/export and recovery UX.
3. Execute public/protected format tests on macOS; retain `.3105pass` limitation until original evidence exists.
4. Add backup inventory/history, validate old journals and test all rollback/recovery cases.
5. Keep App Groups excluded until their runtime application and restoration semantics are independently demonstrated.
6. Execute WallpaperLab runtime fixtures, then device PosterBoard validation.
7. Finish interface/localization end-to-end checks and run Apple build validation workflow against the exact current source revision.
