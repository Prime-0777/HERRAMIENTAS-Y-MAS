# WQ Files 3105 migration status

The broad feature-by-feature implementation state is tracked in
[`FEATURE_COMPLETION_MATRIX.md`](./FEATURE_COMPLETION_MATRIX.md). That matrix
marks multi-bundle apply/restore as implemented and connected but not yet
runtime-tested or device-validated. Backup history, standalone Workspace
exchange, and target-device checks remain partial or pending.

## Project identity

The base project is `WQFiles-GitHub`. Evidence:

- It contains the normal WQ Files build and publication workflow.
- `build.sh` compiles the integrated WQ patch, `.tendies`, and WallpaperLab sources.
- `WQFiles3105-0.9.75` is missing the nine WallpaperLab implementation/test files present here.
- No IPA or Git history exists in the workspace, so the exact artifact that produced the user's previous release cannot be proven.

The Bundle ID remains `cz.kolbi.wqfiles`. No internal identifier was changed.

## Implemented in this pass

- WallpaperLab UI now uses one operation-in-progress state, disables concurrent controls, shows an operation prompt, and reloads only after the service confirms completion or failure.
- Delete, install, restore, reset, and `.tendies` import execute through `WQWallpaperLabManager` on background work queues.
- Mutating operations do not show success before the Objective-C bridge receives a result.
- Wallpaper device access operations use an in-process `NSLock` plus a POSIX `flock` lock file, fail closed if the mutating lock cannot be acquired, and prevent other processes in the app environment from entering install/restore/reset concurrently.

- Portable Windows/POSIX test platform separation for Apple-only fixtures.
- Portable catalog writes on Windows without using POSIX directory fsync.
- `.3105pass` import/export policy now requires the real protected `3105PATCH` envelope; public packages named `.3105pass` are rejected.
- Protected package import/export handling in the Installed UI and package store.
- Runtime Apple fixtures cover public `.3105pass` rejection, private package acceptance, wrong passwords, corruption, truncation, import, and export.
- Default build artifact name set to `WQ Files 3105.ipa`.
- GitHub Actions uploads `WQ-Files-3105-Apple-Validation` for logs and the validation `.app`. It uploads `WQ-Files-3105-IPA` only when all signing secrets are configured and the signed build succeeds.

## `.3105pass`

No distinct `.3105pass` codec is present in the 3105 source tree. `.3105pass` is implemented only as an alias for the authenticated, password-protected `3105PATCH` envelope. Public packages, wrong passwords, corrupt data, truncation, and unsupported headers are rejected. Unknown dialer-specific containers remain unsupported until a real sample and format specification are available.

## WallpaperLab and `.tendies`

The implementation contains a separate `.tendies` importer and WallpaperLab staging/install/restore flow. It validates ZIP structure, traversal, symlinks, archive limits, descriptor trees, layouts, receipts and backup roots. Apple runtime fixtures cover valid import/install/restore, traversal, symlinks, missing descriptors, invalid receipts/journals, unauthorized roots, reset and rollback policy. Device-level installation still requires iOS permissions and is not claimed as validated on Windows.

The UI is connected to real package import, delete, install, receipt restore and reset services. Concurrent mutations are blocked within and across processes. Reset removes only directories listed in validated active WallpaperLab receipts, not unrelated custom descriptor directories. Mutation cancellation is intentionally not advertised: Apple/iOS operations do not expose a verified cooperative cancellation boundary for destructive work; safe cancellation is available through normal confirmation dialogs before work starts and document-picker cancellation before import.

## Validation

- Latest Windows portable Python run: **71 tests total, 48 passed, 23 skipped, 0 failed**. The previously missing alert and patch-file labels are now translated in all 44 localization tables. Eight signing-profile entitlement checks pass, including the CLI path used by the build. The 23 skips are not passes.
- Isolated `test_build.py` run: **32 tests total, 10 passed, 22 skipped, 0 failed**. The skipped staged-build fixtures require Apple build tools.
- `tests/browser_ui_regressions.py` passes when run with `PYTHONUTF8=1`. Its earlier Windows run failed while reading UTF-8 `main.m` with the Windows cp1252 default encoding; this is a host encoding issue, not a passing run. macOS normally uses UTF-8, but the macOS result has not been observed.
- `bash tests/run_all_tests.sh` was not run: this Windows environment has no Bash, `xcrun`, Xcode, `swift`, or `swiftc`. The runner begins by asking `xcrun` for the macOS SDK, so it cannot execute here.
- No Apple Swift/Objective-C runtime fixtures, strict iOS arm64 syntax/link checks, full build, simulator, or device validation has run. The available Windows checks do not substitute for those validations.

## GitHub Actions validation and signed IPA

The workflow uses a custom build script rather than an Xcode project:

- It runs on `macos-15`, verifies that `xcode-select -p` points to a full Xcode app (including versioned Xcode app names), and records its path, Xcode, iPhoneOS SDK, macOS SDK, Swift version, and checked-out revision.
- It runs `tests/run_all_tests.sh` exactly once. `build.sh` receives `WQ_SKIP_PREFLIGHT=1` in the later build step to avoid repeating that suite.
- The test runner writes named compile/run logs under `.work/tests/all.*`; the workflow saves its console output and pass/fail marker under `.work/build/`.
- If no signing secrets are configured, the workflow sets `WQ_VALIDATE_ONLY=1`, compiles and validates the app, and retains the ad-hoc-signed `.app`. This branch does not create an IPA.
- For signed packaging, all three repository secrets are required: `IOS_CERTIFICATE_P12_BASE64`, `IOS_CERTIFICATE_PASSWORD`, and `IOS_PROVISIONING_PROFILE_BASE64`. The runner imports the P12 into a temporary keychain, checks there is exactly one valid signing identity, decodes the profile, and removes the temporary signing assets afterward.
- `build.sh` validates that the unexpired profile matches `cz.kolbi.wqfiles`, contains `group.cz.kolbi.wqfiles`, and authorizes the P12 certificate and requested entitlements. Signed entitlements include the profile's app/team identifiers and only the authorized App Group and keychain settings. Missing or partial secrets, invalid signing assets, a failed test, or a failed build prevent IPA upload.
- The signed branch compiles and validates the app, embeds the provisioning profile, signs it with the selected identity, packages the IPA, verifies the archive, and writes `.work/build/WQFiles.ipa`. The separate `WQ-Files-3105-IPA` artifact is uploaded only after the workflow succeeds. It is a workflow artifact, not an App Store Connect submission or a GitHub Release.
- The evidence artifact includes logs and build evidence from `.work`; the IPA is uploaded separately and excluded from the evidence artifact.
- A failed test or build exits nonzero and the `if: always()` artifact step retains available logs. A missing evidence directory fails artifact upload rather than silently presenting an empty successful result.
- The workflow triggers on `main` pushes or `workflow_dispatch`. GitHub Actions checks out only the triggering commit/ref, so Windows worktree changes must be transferred to GitHub by the user. No commit, push, or dispatch is automatic.

The three signing secret values, profile requirements, PowerShell Base64 instructions, workflow dispatch steps, and artifact download instructions are documented in the README's “Build and download an IPA with GitHub Actions” section. No certificate, profile, or signing secret is present in the repository.

## Functional follow-up

- Workspace snapshots now persist SHA-256 digests for the current files and remove entries for files deleted from the workspace. Older manifests without `fileDigests` remain readable; the next export synchronizes the field.
- Protected package duplicate detection now checks both `.3105` and `.3105pass`.
- Installed rows now show `.3105`/`.3105pass` files rejected by the codec as invalid instead of labeling them as normal patches.
- Runtime coverage was added for edited/added/deleted workspace digests, legacy workspace manifests, and duplicate protected package imports. These Apple runtime tests have not run yet.
- Restore and active-journal lookup now use a lock-protected strict journal reader. Corrupt/missing journals, invalid record paths, bad original-backup digests, and incomplete restore recovery snapshots report recovery-required instead of being silently treated as no active receipt. Runtime corruption/incomplete-journal tests were added but not run here.
- Multi-bundle application and restoration now use one transaction ID and one v2 journal containing every application bundle ID, destination fingerprint, file record, original backup, and created-directory record. The manager requires an exact bundle-ID-to-container mapping; the UI resolves application containers individually and requests access before starting. An apply failure rolls back prior bundle writes; joint restore validates every fingerprint before modifying any destination and compensates if restoration fails.
- Before applying, the transaction checks write/search access for each existing target parent and each required directory's nearest existing parent across all bundles. A Swift regression case covers an unwritable second destination and verifies that neither bundle is changed; this runtime test still requires macOS.
- New Patch accepts additional application bundle IDs and creates matching bundle-ID folders in the Workspace. Files from each destination must be placed under that bundle's Workspace root; Installed derives destinations from the package rather than asking for one manual bundle ID. App Groups are excluded from this patch transaction scope and rejected as targets.
- The Workspace-first New Patch form now collects Project name, optional Author, multiple installed Application bundle IDs, an optional password, and the Private Patch flag. Creation resolves and requests access to each selected Application container, then creates the real `.3105` or protected `.3105pass` package and its per-bundle Workspace. Static Windows checks cover the UI/service connections; the Swift creation fixtures and UIKit flow have not been run on macOS/iOS.
- The package password protects the exported `.3105pass` payload, not the editable Workspace directory. A locally authored Private Patch retains its Workspace under the app's Documents area; Workspace files and its manifest use iOS complete file protection, not encryption with the patch password. Imported private packages do not automatically receive an editable Workspace.
- Compared with 3105, WQ's imported protected-patch UI had exposed its stored package name, the containing Patches folder, and target bundle IDs in the successful apply/restore message. It now uses a generic protected-patch label, hides folder navigation when no author Workspace exists, and shows no target IDs after those operations. Local author Workspaces remain editable. Passwords are re-entered for protected operations; unlike 3105's `PatchKeyStore`, WQ does not persist the content key.
- The original 3105 browser's Replace action accepts a selected document and atomically streams it over a file, but that `FileReplacementService` does not itself keep a restore backup. WQ's existing browser uses its conditional write service, which backs up the old contents, and exposes Restore to Original Location; a one-file patch also uses the existing transaction journal to restore its original. These are existing connected services, not a new patch-specific replacement engine.
- Installed now has a Patch Files view for inspectable packages. Each file row shows the manifest-declared bundle and relative path; Replace and Restore call the existing `WQPatchTransaction` with a rule-scoped journal, backup, target validation, and conditional write. The rule ID, patch ID, destination, backup, and transaction remain linked, including journal-only restore entries if a Workspace rule was removed. Workspace-less protected imports remain opaque and cannot open this view; package-wide apply/restore remains the private-package path. Manual Node source assertions and the current portable Python suite passed on Windows; the Swift transaction cases and native UI have not run.
- Original 3105 imports the `3105PATCH` codec as `.3105`. WQ accepts `.3105pass` only as an extension for its protected `3105PATCH` envelope. No authentic Dialer package was available, so this is not a claim of Dialer `.3105pass` compatibility.
- New journals use schema v3. It retains the v2 multi-bundle fields and adds optional `sourceRuleID` for a single-rule transaction; old schema-v2 multi-bundle and schema-v1 single-bundle journals remain readable, with v1 ownership inferred only from its legacy `bundleID`. Rule-scoped apply/restore, partial status, corrupt backup, rollback and concurrency fixtures were added but have not run without macOS/Xcode.

### Manual macOS validation-only fallback

Requirements and project shape:

- Use macOS with a **full Xcode installation selected by `xcode-select`**, including the macOS and iPhoneOS SDKs. Command Line Tools alone do not provide the `appintentsmetadataprocessor` required by `build.sh`. The app is built for arm64, Swift 5 with warnings as errors, and a minimum deployment target of iOS 15.0. `build.sh` also checks the App Group entitlement and the SDK version stamped into the final binary.
- This repository has no `.xcodeproj`, `.xcworkspace`, or `Package.swift`; the supported build/test entry points are `build.sh` and `tests/run_all_tests.sh`.
- The runner needs Bash, `xcrun`, Apple Clang/Swift toolchains, Perl (its per-test timeout runner), `plutil`, and Python 3. The discovered Python tests use the standard library; no third-party Python package or fixture download is required.
- By inspection, `tests/run_all_tests.sh` runs the Objective-C/Foundation fixtures, `WQPatchTests` (Swift), `WallpaperLabTests` (Swift), runtime localization tests, Python unit tests, browser UI regressions, strict iOS arm64 syntax/link checks, plist lint, and Bash syntax checks. This is a review of the script, not confirmation that these suites executed successfully on macOS.
- `WQ_SKIP_IOS_CHECK=1` skips only the final strict iOS arm64 syntax/link checks. It does **not** make the runner portable to Windows or skip the macOS SDK, Swift/Objective-C runtime fixtures, localization tests, or Python tests.

The localization and portable Python checks now pass on Windows. The complete Apple runner has not been executed here. The commands below are a manual no-signing fallback for a macOS checkout containing the exact current files, including untracked sources and tests. They collect evidence and retain a validation `.app`; they do not create an IPA. For signed IPA output, use the configured GitHub Actions workflow.

```bash
set -euo pipefail
mkdir -p .work/build
xcode-select -p
case "$(xcode-select -p)" in
  */Xcode*.app/Contents/Developer) ;;
  *) echo "Full Xcode installation not selected" >&2; exit 1 ;;
esac
xcodebuild -version | tee .work/build/toolchain.log
xcrun --sdk iphoneos --show-sdk-version | tee -a .work/build/toolchain.log
xcrun --sdk macosx --show-sdk-version | tee -a .work/build/toolchain.log
swift --version | tee -a .work/build/toolchain.log
bash tests/run_all_tests.sh 2>&1 | tee .work/build/tests-console.log
WQ_SKIP_PREFLIGHT=1 \
WQ_VALIDATE_ONLY=1 \
WQ_VALIDATION_APP_PATH=.work/build/WQFiles.app \
bash build.sh 2>&1 | tee .work/build/application-build.log
```

The validation-app path must not already exist. Download or retain `.work/tests/` and `.work/build/` to inspect per-suite logs, the build log, and the compiled app. These commands are not a replacement for the signed GitHub Actions branch; they do not use a provisioning profile or create an IPA.

The build command uses `WQ_SKIP_PREFLIGHT=1` because the runner is invoked explicitly immediately before it; this avoids running the preflight twice. The validation-only build still compiles and links the app and checks its metadata, signature, and entitlements. The retained ad-hoc-signed `.app` is build evidence, not proof of device installability. Device testing needs the existing authorized signing/sideload process and valid entitlements; do not generate or publish an IPA for this validation task.

### Replace/Restore checks on an authorized iOS device

Use a disposable test app/container and test files only. Do not select protected iOS system locations or real user data. Install a build signed through the project's existing authorized process; the validation-only build alone does not establish that it can be installed on a device.

1. In WQ Files, create or import a patch with at least two file rules for the test Application bundle. Keep known original-file hashes and ensure each file is disposable.
2. Open the patch's **Patch Files** view. For the first rule, select its intended destination in the authorized test container and invoke **Replace**. Confirm that only that target changed, the operation reports its actual result, and the rule's journal/backup entry identifies the same patch, rule, bundle, and relative path.
3. Invoke **Restore** from that same rule. Confirm the original hash is restored and the second rule's target and backup are unchanged. Repeat Replace/Restore for the second rule and confirm it uses an independent backup/transaction.
4. Apply a rule, physically remove its replacement file from the Workspace using the app's normal Workspace file management, then reopen Installed and restore from the journal-only entry. Confirm the original file is restored even though the rule is absent from the current Workspace snapshot. A new Swift fixture for this case is present in `tests/WQPatchTests.swift`; it remains unexecuted until macOS.
5. On disposable copies, verify that a wrong destination, denied permission, modified destination, and invalid/corrupt backup produce an explicit failure, do not report success, and preserve the journal/recovery evidence. Check that the other rule remains unaffected.
6. If testing an imported protected package without an author Workspace, verify only its generic operation status and that no protected file names, paths, or contents are exposed. Do not use a non-authentic package to claim Dialer compatibility.

Record device model, iOS version, signing method, exact app revision, operation outcome, and sanitized logs. Do not include patch contents, private package names, user paths, or other sensitive data in shared evidence. These steps are a test plan, not completed device validation.

### GitHub Actions source-revision constraint

`actions/checkout@v4` checks out the commit/ref that triggered the workflow; it cannot see uncommitted changes or untracked files in this Windows worktree. The current workflow can validate the exact present state only after that state is transferred to a Mac checkout or, once separately authorized, committed and pushed to a branch and that branch/ref is selected for `workflow_dispatch`. No commit, push, or remote workflow dispatch was performed for this preparation task.

### Preparation checks run in this Windows session

- Full portable Python discovery: 71 tests, 48 passed, 23 skipped, 0 failed.
- Isolated build/static Python suite: 32 tests, 10 passed, 22 skipped, 0 failed.
- Browser UI regression checks: passed with `PYTHONUTF8=1`; the prior default-codepage Windows attempt failed to decode `main.m`.
- `.github/workflows/build.yml` parsed successfully with PyYAML; the workflow was not run on a GitHub-hosted macOS runner.
- The historical counts of 39 passed/22 skipped and 60 passed/22 skipped cannot be reconciled conclusively without the prior raw commands or logs. The current discovery reports 71 tests, 48 passed, 23 skipped, and 0 failed.
- The Swift regression case for physical Workspace-file deletion followed by journal-based rule restoration was added for Mac execution. It has not been compiled or run here.
- No full runner, Apple build, Xcode workflow, simulator, or device test ran. No IPA was created.

### WallpaperLab lock scope and required device checks

- `NSLock` serializes participants within one process. `flock` serializes cooperating processes that open the same `.wallpaperlab.operations.lock` under the same app's `Application Support/WallpaperLab/Backups` directory.
- Permission probing and receipt reads now use the same lock because probes create/remove temporary directories and receipts may change during install/restore. `flock` retries on `EINTR`; lock acquisition errors fail closed.
- The lock is not a system-wide PosterBoard lock. Separate app installations/sandboxes do not share this per-app `Application Support` file, and unrelated PosterBoard writers do not participate. No guarantee is made against those writers; existing root, receipt, journal and fingerprint checks remain necessary.
- On a signed device build, validate two cooperating processes against the same app data directory: hold the lock in one process and confirm install/restore/reset/probe/receipt access in the other waits; release it and verify completion. Also test termination while holding the lock, relaunch/recovery, lock-file symlink/replacement, permission denial, concurrent external PosterBoard changes, and journal/receipt recovery. Verify that only authorized app processes can access the actual PosterBoard container.
- macOS runtime fixtures can validate package/backup/restore logic against test directories, but cannot demonstrate real PosterBoard access, iOS sandbox grants, signing entitlements, or device recovery behavior.

## Status

- IMPLEMENTADO: `.3105pass` policy, protected package codec, WallpaperLab ZIP staging, install/restore/reset/receipt services, POSIX cross-process locking, receipt-owned Reset, Apple test fixtures, and build workflow.
- CONECTADO: Installed patch controls, `.3105pass` import/export, and WallpaperLab interface controls to real Swift services.
- PROBADO: 48 portable Python tests passed; 23 skipped and 0 failed in the latest full Python run. All 15 localization tests and eight signing-profile entitlement tests passed; the isolated `test_build.py` checks passed 10 tests with 22 skips.
- VALIDADO: no complete application/build validation; only individual portable host checks have passed.
- PENDIENTE: run `tests/run_all_tests.sh` and the no-signing validation branch on GitHub Actions; after configuring real Apple signing assets, run the signed IPA branch; compile and execute the new Swift Workspace-removal recovery case; validate Replace/Restore on an authorized iOS device, including independent rules and failure cases. Apple Swift/Objective-C compilation, iOS linkage, Apple-only fixtures, cross-process lock tests on iOS, and device access remain unvalidated.
- No IPA was generated in this pass.
