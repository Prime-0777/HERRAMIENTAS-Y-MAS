import Foundation
import CryptoKit
import Darwin

private enum TestFailure: Error {
    case assertion(String)
    case injected
}

private struct TestEnvelope: Codable {
    var schemaVersion: Int
    var keyAADVersion: Int?
    var packageID: UUID
    var isPasswordProtected: Bool
    var kdfSalt: Data?
    var kdfIterations: Int?
    var wrappedContentKey: Data?
    var publicContentKey: Data?
    var keyFingerprint: Data
    var encryptedPayload: Data
}

private struct TestPayload: Codable {
    var project: WQPatchProject
    var replacementDigests: [String: Data]
}

private enum TestJournalStatus: String, Codable {
    case prepared
    case applying
    case applied
    case restoring
    case restored
    case rolledBack
}

private struct TestJournalRecord: Codable {
    let ruleID: UUID
    let bundleID: String?
    let relativePath: String
    let originalExisted: Bool
    let originalBackup: String?
    let originalDigest: Data?
    let originalMode: UInt16?
    let replacementMode: UInt16
    let replacementDigest: Data
    var recoveryFile: String?
    var recoveryMode: UInt16?
}

private struct TestJournalTarget: Codable {
    let bundleID: String
    let relativePath: String
}

private struct TestRestoreAttempt: Codable {
    let attemptedAt: Date
    let result: String
}

private struct TestJournal: Codable {
    let schemaVersion: Int
    let transactionID: UUID
    let projectID: UUID
    let bundleID: String
    let containerFingerprint: Data
    let createdAt: Date
    var status: TestJournalStatus
    var records: [TestJournalRecord]
    let createdDirectories: [String]
    var recoveryDirectoryName: String?
    var restoreAttempts: [TestRestoreAttempt]?
    let bundleIdentifiers: [String]?
    let containerFingerprints: [String: Data]?
    let createdDirectoryTargets: [TestJournalTarget]?
}

private struct LegacyJournalRecord: Codable {
    let ruleID: UUID
    let relativePath: String
    let originalExisted: Bool
    let originalBackup: String?
    let originalDigest: Data?
    let originalMode: UInt16?
    let replacementMode: UInt16
    let replacementDigest: Data
    var recoveryFile: String?
    var recoveryMode: UInt16?
}

private struct LegacyJournal: Codable {
    let schemaVersion: Int
    let transactionID: UUID
    let projectID: UUID
    let bundleID: String
    let containerFingerprint: Data
    let createdAt: Date
    var status: TestJournalStatus
    var records: [LegacyJournalRecord]
    let createdDirectories: [String]
    var recoveryDirectoryName: String?
    var restoreAttempts: [TestRestoreAttempt]?
}

private struct LegacyProject: Codable {
    let id: UUID
    let name: String
    let createdAt: Date
    let updatedAt: Date
    let rules: [WQPatchRule]
}

@main
private enum WQPatchTests {
    private static let bundleID = "com.example.patchtests"

    static func main() throws {
        if CommandLine.arguments.count == 4,
           CommandLine.arguments[1] == "--crash-after-first-replacement" {
            try crashAfterFirstReplacement(
                containerRoot: URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true),
                backupRoot: URL(fileURLWithPath: CommandLine.arguments[3], isDirectory: true)
            )
            return
        }
        if CommandLine.arguments.count == 5,
           CommandLine.arguments[1] == "--crash-after-first-multi-bundle-replacement" {
            try crashAfterFirstMultiBundleReplacement(
                firstRoot: URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true),
                secondRoot: URL(fileURLWithPath: CommandLine.arguments[3], isDirectory: true),
                backupRoot: URL(fileURLWithPath: CommandLine.arguments[4], isDirectory: true)
            )
            return
        }
        try testPackageRoundTrips()
        try testWorkspaceSeededPatchCreation()
        try testLegacySchemaRoundTrips()
        try testLegacyProjectFields()
        try testPrivatePackages()
        try testProtectedPassExtensionPolicy()
        try testImportExportAndCorruption()
        try testWorkspaceSynchronization()
        try testPathValidationAndSymlinks()
        try testDuplicateTargets()
        try testMultiBundleApplyAndRestore()
        try testSchemaTwoJournalRestore()
        try testMultiBundlePermissionsPreflight()
        try testMultiBundleRollbackAndFingerprintValidation()
        try testLegacyJournalRestore()
        try testConcurrentMultiBundleApply()
        try testMultiBundleInterruptedApplyRecovery()
        try testApplyTwiceAndRestore()
        try testIndividualRuleTransactions()
        try testRuleRestoreAfterWorkspaceFileRemoval()
        try testIndividualRuleFailuresAndRecovery()
        try testConcurrentRuleApply()
        try testRuleInspectionPrivacyBoundary()
        try testInstallationStatusInspection()
        try testValidatedJournalInspection()
        try testNewDirectoriesAreRemovedOnRestore()
        try testCrossProjectTargetCollision()
        try testExternalModificationIsRejected()
        try testApplyFailureRollsBack()
        try testInterruptedApplyRecoversAfterRestart()
        try testRestoreFailurePreservesBackups()
        print("WQPatch runtime tests: PASS")
    }

    private static func testPackageRoundTrips() throws {
        let project = makeProject(name: "Public", rules: [
            makeRule(path: "Documents/sample.bin", replacement: Data("replacement".utf8))
        ])
        let package = try WQPatchCodec.encode(project: project, password: nil)
        let decoded = try WQPatchCodec.decode(package)
        try check(decoded == project, "public package round trip preserves project metadata and content")
    }

    private static func testWorkspaceSeededPatchCreation() throws {
        try withTemporaryDirectory { directory in
            let bundleIDs = ["com.example.first", "com.example.second"]
            let cases: [(String, Bool, String?, String)] = [
                ("Public Draft", false, nil, "3105"),
                ("Password Draft", false, "optional password", "3105pass"),
                ("Private Draft", true, "private password", "3105pass")
            ]

            for (name, isPrivate, password, expectedExtension) in cases {
                let project = WQPatchProject(
                    name: name,
                    author: "Test Author",
                    isPrivate: isPrivate,
                    bundleIdentifiers: bundleIDs,
                    directories: [],
                    rules: []
                )
                try WQPatchCodec.validate(project)
                let patchesRoot = directory.appendingPathComponent(name, isDirectory: true)
                let packageURL = try WQPatchPackageStore.createPackage(
                    for: project,
                    password: password,
                    in: patchesRoot
                )
                try check(
                    packageURL.pathExtension == expectedExtension,
                    "package extension reflects password protection"
                )
                let packageData = try Data(contentsOf: packageURL)
                let decoded = try WQPatchCodec.decode(packageData, password: password)
                try check(decoded.project == project, "metadata-only package preserves all selected bundles")

                guard let workspaceURL = try WQPatchWorkspaceStore.workspaceURL(
                    projectID: project.id,
                    in: patchesRoot
                ) else {
                    throw TestFailure.assertion("new patches receive a Workspace")
                }
                for bundleID in bundleIDs {
                    var isDirectory = ObjCBool(false)
                    let bundleRoot = workspaceURL.appendingPathComponent(bundleID, isDirectory: true)
                    try check(
                        FileManager.default.fileExists(atPath: bundleRoot.path, isDirectory: &isDirectory)
                            && isDirectory.boolValue,
                        "Workspace creates a directory for each Application bundle"
                    )
                }

                let replacementURL = workspaceURL
                    .appendingPathComponent(bundleIDs[1], isDirectory: true)
                    .appendingPathComponent("Documents", isDirectory: true)
                    .appendingPathComponent("settings.bin")
                try FileManager.default.createDirectory(
                    at: replacementURL.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try Data("workspace content".utf8).write(to: replacementURL)
                let snapshot = try WQPatchWorkspaceStore.snapshot(
                    baseProject: project,
                    workspaceURL: workspaceURL
                )
                try check(
                    snapshot.rules.count == 1
                        && snapshot.rules[0].bundleID == bundleIDs[1]
                        && snapshot.rules[0].relativePath == "Documents/settings.bin"
                        && snapshot.isPrivate == isPrivate,
                    "Workspace snapshot preserves bundle mapping and privacy"
                )
            }

            let emptyProject = WQPatchProject(
                name: "Empty Draft",
                bundleIdentifiers: bundleIDs,
                directories: [],
                rules: []
            )
            try expectFailure("an empty Workspace draft cannot be applied") {
                _ = try WQPatchTransaction.apply(
                    project: emptyProject,
                    containerRoots: [:],
                    backupRoot: directory.appendingPathComponent("empty-backups", isDirectory: true)
                )
            }
            try check(
                !FileManager.default.fileExists(
                    atPath: directory.appendingPathComponent("empty-backups").path
                ),
                "rejected empty patch does not create transaction backups"
            )
        }
    }

    private static func testLegacySchemaRoundTrips() throws {
        let project = makeProject(name: "Legacy Schemas", rules: [
            makeRule(path: "Documents/legacy-schema.bin", replacement: Data("legacy".utf8))
        ])
        for version in 1...2 {
            for password in [String?](arrayLiteral: nil, "legacy password") {
                let package = try WQPatchCodec.encode(
                    project: project,
                    password: password,
                    schemaVersion: version
                )
                let summary = try WQPatchCodec.inspect(package)
                try check(summary.schemaVersion == version, "legacy schema version is retained")
                try check(
                    try WQPatchCodec.decode(package, password: password) == project,
                    "legacy schema package round trip preserves project"
                )
            }
        }
    }

    private static func testLegacyProjectFields() throws {
        let rule = makeRule(path: "Documents/legacy.bin", replacement: Data("legacy".utf8))
        let legacy = LegacyProject(
            id: UUID(),
            name: "Legacy",
            createdAt: Date(),
            updatedAt: Date(),
            rules: [rule]
        )
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let decoded = try PropertyListDecoder().decode(WQPatchProject.self, from: encoder.encode(legacy))
        try check(
            decoded.author.isEmpty
                && !decoded.isPrivate
                && decoded.bundleIdentifiers.isEmpty
                && decoded.allBundleIdentifiers == [bundleID],
                  "legacy project defaults and derived bundle identifiers remain compatible")
    }

    private static func testPrivatePackages() throws {
        let project = makeProject(name: "Private", isPrivate: true, rules: [
            makeRule(path: "Documents/private.bin", replacement: Data("secret".utf8))
        ])
        try expectFailure("private package without password") {
            _ = try WQPatchCodec.encode(project: project, password: nil)
        }
        let package = try WQPatchCodec.encode(project: project, password: "correct horse")
        try check(try WQPatchCodec.decode(package, password: "correct horse") == project,
                  "private package accepts correct password")
        try expectFailure("private package rejects wrong password") {
            _ = try WQPatchCodec.decode(package, password: "incorrect")
        }
        var envelope = try decodeEnvelope(package)
        envelope.wrappedContentKey = nil
        try expectFailure("private package requires a wrapped content key") {
            _ = try WQPatchCodec.decode(encodeEnvelope(envelope), password: "correct horse")
        }
        envelope = try decodeEnvelope(package)
        envelope.publicContentKey = Data(repeating: 0x7f, count: 32)
        try expectFailure("private package rejects public content keys") {
            _ = try WQPatchCodec.decode(encodeEnvelope(envelope), password: "correct horse")
        }

        let publicProject = makeProject(
            id: project.id,
            name: project.name,
            isPrivate: false,
            rules: project.rules
        )
        let publicPackage = try WQPatchCodec.encode(project: publicProject, password: nil)
        var publicEnvelope = try decodeEnvelope(publicPackage)
        guard let contentKey = publicEnvelope.publicContentKey else {
            throw TestFailure.assertion("public package exposes a content key")
        }
        var payload = try decodePayload(publicEnvelope, contentKey: contentKey)
        payload.project = project
        let payloadEncoder = PropertyListEncoder()
        payloadEncoder.outputFormat = .binary
        let aad = Data("3105PATCH/v\(publicEnvelope.schemaVersion)/payload/\(project.id.uuidString)".utf8)
        guard let encryptedPayload = try AES.GCM.seal(
            payloadEncoder.encode(payload),
            using: SymmetricKey(data: contentKey),
            authenticating: aad
        ).combined else {
            throw TestFailure.assertion("test payload should encrypt")
        }
        publicEnvelope.encryptedPayload = encryptedPayload
        try expectFailure("private payload cannot use an unprotected envelope") {
            _ = try WQPatchCodec.decode(encodeEnvelope(publicEnvelope))
        }
    }

    private static func testProtectedPassExtensionPolicy() throws {
        let publicProject = makeProject(name: "Public Pass Alias", rules: [
            makeRule(path: "Documents/public.bin", replacement: Data("public".utf8))
        ])
        let publicPackage = try WQPatchCodec.encode(project: publicProject, password: nil)
        try expectFailure("public package with .3105pass extension is rejected") {
            try WQPatchCodec.validateImportExtension(publicPackage, sourceExtension: "3105pass")
        }
        try check(
            (try WQPatchCodec.inspect(publicPackage)).isPasswordProtected == false,
            "public package remains unprotected"
        )

        let privateProject = makeProject(name: "Private Pass Alias", isPrivate: true, rules: [
            makeRule(path: "Documents/private.bin", replacement: Data("private".utf8))
        ])
        let privatePackage = try WQPatchCodec.encode(project: privateProject, password: "test pass")
        try WQPatchCodec.validateImportExtension(privatePackage, sourceExtension: "3105pass")
        try check(
            (try WQPatchCodec.inspect(privatePackage)).isPasswordProtected,
            "protected 3105PATCH package is accepted for .3105pass"
        )
        try WQPatchCodec.validateImportExtension(privatePackage, sourceExtension: "3105")

        var truncated = privatePackage
        truncated.removeLast(12)
        try expectFailure("truncated private .3105pass package is rejected") {
            _ = try WQPatchCodec.decode(truncated, password: "test pass")
        }

        var corrupt = privatePackage
        corrupt[corrupt.count - 1] ^= 0x01
        try expectFailure("corrupted private .3105pass package is rejected") {
            _ = try WQPatchCodec.decode(corrupt, password: "test pass")
        }

        try expectFailure("wrong password is rejected") {
            _ = try WQPatchCodec.decode(privatePackage, password: "wrong pass")
        }
        try expectFailure("unsupported extension is rejected") {
            try WQPatchCodec.validateImportExtension(privatePackage, sourceExtension: "zip")
        }

        try withTemporaryDirectory { directory in
            let source = directory.appendingPathComponent("private.3105pass")
            let importedRoot = directory.appendingPathComponent("Imported", isDirectory: true)
            let exported = directory.appendingPathComponent("exported.3105pass")
            try privatePackage.write(to: source)
            let rejectedRoot = directory.appendingPathComponent("Rejected", isDirectory: true)
            try expectFailure("protected import rejects an incorrect password") {
                _ = try WQPatchPackageStore.importPackage(
                    from: source,
                    password: "wrong pass",
                    into: rejectedRoot
                )
            }
            try check(
                !FileManager.default.fileExists(atPath: rejectedRoot.path),
                "failed protected import leaves no package or Workspace"
            )
            let imported = try WQPatchPackageStore.importPackage(
                from: source,
                password: "test pass",
                into: importedRoot
            )
            try check(imported.pathExtension.lowercased() == "3105pass",
                      "protected import is stored with .3105pass")
            try check(
                try WQPatchWorkspaceStore.workspaceURL(
                    projectID: privateProject.id,
                    in: importedRoot
                ) == nil,
                "imported private packages do not expose an editable Workspace"
            )
            try expectFailure("duplicate protected package imports are rejected") {
                _ = try WQPatchPackageStore.importPackage(
                    from: source,
                    password: "test pass",
                    into: importedRoot
                )
            }
            try WQPatchPackageStore.exportPackage(
                at: imported,
                password: "test pass",
                to: exported
            )
            let exportedData = try Data(contentsOf: exported)
            try check(
                (try WQPatchCodec.inspect(exportedData)).isPasswordProtected,
                "protected export remains password protected"
            )
            let exportedProject = try WQPatchCodec.decode(exportedData, password: "test pass")
            try check(
                exportedProject == privateProject,
                "an imported private package can be exported again without losing its contents"
            )

            let container = directory.appendingPathComponent("private-container", isDirectory: true)
            let target = container.appendingPathComponent("Documents/private.bin")
            try FileManager.default.createDirectory(
                at: target.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("original".utf8).write(to: target)
            let backups = directory.appendingPathComponent("private-backups", isDirectory: true)
            _ = try WQPatchTransaction.apply(
                project: exportedProject,
                containerRoot: container,
                backupRoot: backups
            )
            try check(
                try Data(contentsOf: target) == Data("private".utf8),
                "the validated private package applies its replacement content"
            )
            try WQPatchTransaction.restore(
                projectID: exportedProject.id,
                containerRoot: container,
                backupRoot: backups
            )
            try check(
                try Data(contentsOf: target) == Data("original".utf8),
                "restoring the private package returns the original file"
            )
            let publicSource = directory.appendingPathComponent("public.3105pass")
            try publicPackage.write(to: publicSource)
            try expectFailure("normal public package cannot masquerade as protected .3105pass") {
                try WQPatchPackageStore.importPackage(
                    from: publicSource,
                    password: nil,
                    into: importedRoot
                )
            }
        }
    }

    private static func testImportExportAndCorruption() throws {
        try withTemporaryDirectory { directory in
            let project = makeProject(name: "Importable Patch", rules: [
                makeRule(path: "Documents/imported.bin", replacement: Data("payload".utf8))
            ])
            let source = directory.appendingPathComponent("source.3105")
            let exported = directory.appendingPathComponent("exported.3105")
            let importedRoot = directory.appendingPathComponent("Imported", isDirectory: true)
            let package = try WQPatchCodec.encode(project: project, password: nil)
            try package.write(to: source)
            try WQPatchPackageStore.exportPackage(at: source, password: nil, to: exported)
            let imported = try WQPatchPackageStore.importPackage(
                from: exported,
                password: nil,
                into: importedRoot
            )
            let importedProject = try WQPatchCodec.decode(Data(contentsOf: imported))
            try check(importedProject == project, "import/export preserves package contents")
            try expectFailure("duplicate package imports are rejected") {
                _ = try WQPatchPackageStore.importPackage(
                    from: exported,
                    password: nil,
                    into: importedRoot
                )
            }
            let importedFiles = try FileManager.default.contentsOfDirectory(
                at: importedRoot,
                includingPropertiesForKeys: nil
            )
            try check(importedFiles.count == 1, "duplicate import does not create another package")

            var corrupt = package
            corrupt[corrupt.count - 1] ^= 0x01
            try expectFailure("corrupted package is rejected") {
                _ = try WQPatchCodec.decode(corrupt)
            }
        }
    }

    private static func testWorkspaceSynchronization() throws {
        try withTemporaryDirectory { directory in
            let patchesRoot = directory.appendingPathComponent("Patches", isDirectory: true)
            let secondBundleID = "com.example.workspace.second"
            let now = Date()
            let project = WQPatchProject(
                id: UUID(),
                name: "Workspace",
                author: "Test Author",
                isPrivate: false,
                createdAt: now,
                updatedAt: now,
                bundleIdentifiers: [bundleID, secondBundleID],
                directories: [],
                rules: [
                    makeRule(path: "Documents/changed.bin", replacement: Data("original".utf8)),
                    makeRule(path: "Documents/removed.bin", replacement: Data("to remove".utf8)),
                    WQPatchRule(
                        id: UUID(),
                        bundleID: secondBundleID,
                        relativePath: "Documents/untouched.bin",
                        replacementFilename: "untouched.bin",
                        replacementData: Data("second bundle".utf8)
                    )
                ]
            )
            let packageURL = patchesRoot.appendingPathComponent("Workspace.3105")
            try FileManager.default.createDirectory(at: patchesRoot, withIntermediateDirectories: true)
            try WQPatchCodec.encode(project: project, password: nil).write(to: packageURL)
            guard let workspace = try WQPatchWorkspaceStore.create(
                for: project,
                patchesRoot: patchesRoot
            ) else {
                throw TestFailure.assertion("public patch creates an editable workspace")
            }
            let bundleRoot = workspace.appendingPathComponent(bundleID, isDirectory: true)
            let secondBundleRoot = workspace.appendingPathComponent(secondBundleID, isDirectory: true)
            try check(
                FileManager.default.fileExists(atPath: secondBundleRoot.path),
                "workspace structure creates one destination folder per bundle"
            )
            let manifestURL = workspace.appendingPathComponent(".3105-project.plist")
            var legacyManifest = try PropertyListSerialization.propertyList(
                from: Data(contentsOf: manifestURL),
                options: [],
                format: nil
            ) as? [String: Any] ?? [:]
            legacyManifest.removeValue(forKey: "fileDigests")
            let legacyManifestData = try PropertyListSerialization.data(
                fromPropertyList: legacyManifest,
                format: .binary,
                options: 0
            )
            try legacyManifestData.write(to: manifestURL, options: .atomic)
            let changedFile = bundleRoot.appendingPathComponent("Documents/changed.bin")
            let removedFile = bundleRoot.appendingPathComponent("Documents/removed.bin")
            try Data("edited".utf8).write(to: changedFile)
            try FileManager.default.removeItem(at: removedFile)
            let addedFile = bundleRoot.appendingPathComponent("Documents/New/added.bin")
            try FileManager.default.createDirectory(
                at: addedFile.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("added".utf8).write(to: addedFile)

            let exportedURL = directory.appendingPathComponent("synchronized.3105")
            var exportError: NSError?
            try check(
                WQPatchManager.exportPatch(
                    path: packageURL.path,
                    password: "",
                    destinationPath: exportedURL.path,
                    error: &exportError
                ),
                "export uses the current workspace snapshot"
            )
            let exported = try WQPatchCodec.decode(Data(contentsOf: exportedURL))
            try check(
                exported.name == project.name
                    && exported.author == project.author
                    && exported.allBundleIdentifiers == [bundleID, secondBundleID]
                    && exported.rules.count == 3
                    && exported.rules.contains(where: {
                        $0.relativePath == "Documents/changed.bin"
                            && $0.replacementData == Data("edited".utf8)
                    })
                    && exported.rules.contains(where: {
                        $0.relativePath == "Documents/New/added.bin"
                            && $0.replacementData == Data("added".utf8)
                    })
                    && exported.rules.contains(where: {
                        $0.bundleID == secondBundleID
                            && $0.relativePath == "Documents/untouched.bin"
                            && $0.replacementData == Data("second bundle".utf8)
                    })
                    && !exported.rules.contains(where: { $0.relativePath == "Documents/removed.bin" }),
                "workspace edits and additions are exported while deletions are removed"
            )
            let manifestData = try Data(contentsOf: manifestURL)
            let manifest = try PropertyListSerialization.propertyList(
                from: manifestData,
                options: [],
                format: nil
            ) as? [String: Any]
            let digests = manifest?["fileDigests"] as? [String: Data]
            try check(
                digests?["\(bundleID)/Documents/changed.bin"]
                    == WQPatchCodec.digest(Data("edited".utf8))
                    && digests?["\(bundleID)/Documents/New/added.bin"]
                        == WQPatchCodec.digest(Data("added".utf8))
                    && digests?["\(secondBundleID)/Documents/untouched.bin"]
                        == WQPatchCodec.digest(Data("second bundle".utf8))
                    && digests?["\(bundleID)/Documents/removed.bin"] == nil,
                "workspace synchronization persists digests for current files only"
            )
            try check(
                try WQPatchWorkspaceStore.workspaceURL(projectID: project.id, in: patchesRoot) == workspace,
                "workspace is discoverable by package ID"
            )

            let outside = directory.appendingPathComponent("outside.bin")
            try Data("outside".utf8).write(to: outside)
            let link = bundleRoot.appendingPathComponent("escape.bin")
            let symlinkResult = outside.path.withCString { source in
                link.path.withCString { destination in symlink(source, destination) }
            }
            guard symlinkResult == 0 else {
                throw TestFailure.assertion("test symlink can be created")
            }
            try expectFailure("workspace synchronization rejects symbolic links") {
                _ = try WQPatchWorkspaceStore.snapshot(
                    baseProject: project,
                    workspaceURL: workspace
                )
            }
        }
    }

    private static func testPathValidationAndSymlinks() throws {
        let unsafe = makeProject(name: "Traversal", rules: [
            makeRule(path: "../escape.bin", replacement: Data("bad".utf8))
        ])
        try expectFailure("parent traversal path is rejected") {
            try WQPatchCodec.validate(unsafe)
        }
        let unsafeName = makeProject(name: "../outside", rules: [
            makeRule(path: "Documents/file.bin", replacement: Data("bad".utf8))
        ])
        try expectFailure("unsafe project name is rejected") {
            try WQPatchCodec.validate(unsafeName)
        }
        let absolute = makeProject(name: "Absolute", rules: [
            makeRule(path: "/tmp/escape.bin", replacement: Data("bad".utf8))
        ])
        try expectFailure("absolute path is rejected") {
            try WQPatchCodec.validate(absolute)
        }

        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let outside = directory.appendingPathComponent("outside", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root.appendingPathComponent("Documents", isDirectory: true),
                                                    withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
            let outsideFile = outside.appendingPathComponent("untouched.bin")
            try Data("outside".utf8).write(to: outsideFile)
            let link = root.appendingPathComponent("Documents/link.bin")
            try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: outsideFile.path)
            let project = makeProject(name: "Symlink", rules: [
                makeRule(path: "Documents/link.bin", replacement: Data("replacement".utf8))
            ])
            try expectFailure("symbolic link target is rejected") {
                _ = try WQPatchTransaction.apply(project: project, containerRoot: root, backupRoot: backups)
            }
            try check(try Data(contentsOf: outsideFile) == Data("outside".utf8),
                      "symlink rejection leaves external file unchanged")
        }
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let outside = directory.appendingPathComponent("outside", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: false)
            let outsideFile = outside.appendingPathComponent("target.bin")
            try Data("outside".utf8).write(to: outsideFile)
            try FileManager.default.createSymbolicLink(
                atPath: root.appendingPathComponent("Documents").path,
                withDestinationPath: outside.path
            )
            let project = makeProject(name: "Symlink Parent", rules: [
                makeRule(path: "Documents/target.bin", replacement: Data("replacement".utf8))
            ])
            try expectFailure("symbolic link parent is rejected") {
                _ = try WQPatchTransaction.apply(project: project, containerRoot: root, backupRoot: backups)
            }
            try check(try Data(contentsOf: outsideFile) == Data("outside".utf8),
                      "symlink parent rejection leaves external file unchanged")
        }
    }

    private static func testDuplicateTargets() throws {
        let empty = makeProject(name: "Empty", rules: [])
        try expectFailure("empty packages are rejected") {
            try WQPatchCodec.validate(empty)
        }

        let first = makeRule(path: "Documents/duplicate.bin", replacement: Data("one".utf8))
        let second = makeRule(path: "Documents/duplicate.bin", replacement: Data("two".utf8))
        let project = makeProject(name: "Duplicates", rules: [first, second])
        try expectFailure("duplicate patch targets are rejected") {
            try WQPatchCodec.validate(project)
        }
        let caseCollision = makeProject(name: "Case Collision", rules: [
            makeRule(path: "Documents/Item.bin", replacement: Data("one".utf8)),
            makeRule(path: "documents/item.bin", replacement: Data("two".utf8))
        ])
        try expectFailure("case-folded duplicate patch targets are rejected") {
            try WQPatchCodec.validate(caseCollision)
        }
    }

    private static func testMultiBundleApplyAndRestore() throws {
        for bundleCount in [2, 3] {
            try withTemporaryDirectory { directory in
                let bundleIDs = (0..<bundleCount).map { "com.example.bundle\($0)" }
                let project = makeMultiBundleProject(name: "Multi-bundle \(bundleCount)", bundleIDs: bundleIDs)
                let roots = Dictionary(uniqueKeysWithValues: bundleIDs.enumerated().map { index, identifier in
                    (identifier, directory.appendingPathComponent("container-\(index)", isDirectory: true))
                })
                for (index, bundleID) in bundleIDs.enumerated() {
                    guard let root = roots[bundleID] else {
                        throw TestFailure.assertion("every bundle has its own destination")
                    }
                    let target = root.appendingPathComponent("Documents/state.bin")
                    try FileManager.default.createDirectory(
                        at: target.deletingLastPathComponent(),
                        withIntermediateDirectories: true
                    )
                    try Data("original-\(index)".utf8).write(to: target)
                }

                let backups = directory.appendingPathComponent("backups", isDirectory: true)
                let receipt = try WQPatchTransaction.apply(
                    project: project,
                    containerRoots: roots,
                    backupRoot: backups
                )
                let journal = try PropertyListDecoder().decode(
                    TestJournal.self,
                    from: Data(contentsOf: receipt.journalURL)
                )
                try check(
                    journal.schemaVersion == 3
                        && journal.bundleIdentifiers == bundleIDs
                        && Set(journal.containerFingerprints?.keys.map { $0 } ?? []) == Set(bundleIDs)
                        && journal.records.compactMap(\.bundleID).count == bundleCount,
                    "one v3 journal records every bundle and fingerprint"
                )
                for (index, bundleID) in bundleIDs.enumerated() {
                    let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                    try check(
                        try Data(contentsOf: target) == Data("patched-\(index)".utf8),
                        "multi-bundle apply updates destination \(index)"
                    )
                }
                let report = try WQPatchTransaction.inspectInstallation(
                    project: project,
                    containerRoots: roots,
                    backupRoots: [backups]
                )
                try check(
                    report["state"] as? String == WQPatchInstallationState.installed.rawValue,
                    "all multi-bundle targets are identified as installed"
                )

                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoots: roots,
                    backupRoot: backups
                )
                for (index, bundleID) in bundleIDs.enumerated() {
                    let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                    try check(
                        try Data(contentsOf: target) == Data("original-\(index)".utf8),
                        "multi-bundle restore restores destination \(index)"
                    )
                }
            }
        }
    }

    private static func testSchemaTwoJournalRestore() throws {
        try withTemporaryDirectory { directory in
            let bundleIDs = ["com.example.schema2.first", "com.example.schema2.second"]
            let project = makeMultiBundleProject(name: "Schema two journal", bundleIDs: bundleIDs)
            let roots = Dictionary(uniqueKeysWithValues: bundleIDs.enumerated().map { index, bundleID in
                (bundleID, directory.appendingPathComponent("container-\(index)", isDirectory: true))
            })
            for (index, bundleID) in bundleIDs.enumerated() {
                let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                try FileManager.default.createDirectory(
                    at: target.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try Data("schema2-original-\(index)".utf8).write(to: target)
            }
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoots: roots,
                backupRoot: backups
            )
            var journal = try PropertyListSerialization.propertyList(
                from: Data(contentsOf: receipt.journalURL),
                options: [],
                format: nil
            ) as? [String: Any] ?? [:]
            journal["schemaVersion"] = 2
            journal.removeValue(forKey: "sourceRuleID")
            let schemaTwoData = try PropertyListSerialization.data(
                fromPropertyList: journal,
                format: .binary,
                options: 0
            )
            try schemaTwoData.write(to: receipt.journalURL, options: .atomic)

            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoots: roots,
                backupRoot: backups
            )
            for (index, bundleID) in bundleIDs.enumerated() {
                let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                try check(
                    try Data(contentsOf: target) == Data("schema2-original-\(index)".utf8),
                    "schema-v2 multi-bundle journal remains restorable"
                )
            }
        }
    }

    private static func testMultiBundlePermissionsPreflight() throws {
        guard geteuid() != 0 else { return }
        try withTemporaryDirectory { directory in
            let bundleIDs = ["com.example.writable", "com.example.readonly"]
            let project = makeMultiBundleProject(name: "Multi-bundle permissions", bundleIDs: bundleIDs)
            let roots = Dictionary(uniqueKeysWithValues: bundleIDs.enumerated().map { index, identifier in
                (identifier, directory.appendingPathComponent("container-\(index)", isDirectory: true))
            })
            for (index, bundleID) in bundleIDs.enumerated() {
                let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                try FileManager.default.createDirectory(
                    at: target.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try Data("original-\(index)".utf8).write(to: target)
            }

            let protectedDirectory = roots[bundleIDs[1]]!.appendingPathComponent("Documents")
            guard chmod(protectedDirectory.path, mode_t(0o500)) == 0 else {
                throw TestFailure.assertion("the second destination can be made read-only")
            }
            defer { _ = chmod(protectedDirectory.path, mode_t(0o700)) }

            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try expectFailure("all destination permissions are checked before any bundle is modified") {
                _ = try WQPatchTransaction.apply(
                    project: project,
                    containerRoots: roots,
                    backupRoot: backups
                )
            }
            for (index, bundleID) in bundleIDs.enumerated() {
                let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                try check(
                    try Data(contentsOf: target) == Data("original-\(index)".utf8),
                    "permission failure leaves bundle \(index) untouched"
                )
            }
        }
    }

    private static func testMultiBundleRollbackAndFingerprintValidation() throws {
        try withTemporaryDirectory { directory in
            let bundleIDs = ["com.example.first", "com.example.second"]
            let project = makeMultiBundleProject(name: "Multi-bundle rollback", bundleIDs: bundleIDs)
            let roots = Dictionary(uniqueKeysWithValues: bundleIDs.enumerated().map { index, identifier in
                (identifier, directory.appendingPathComponent("container-\(index)", isDirectory: true))
            })
            for (index, bundleID) in bundleIDs.enumerated() {
                let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                try FileManager.default.createDirectory(
                    at: target.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try Data("original-\(index)".utf8).write(to: target)
            }
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try expectFailure("an incomplete destination map is rejected before modification") {
                _ = try WQPatchTransaction.apply(
                    project: project,
                    containerRoots: [bundleIDs[0]: roots[bundleIDs[0]]!],
                    backupRoot: backups
                )
            }
            try check(
                try Data(contentsOf: roots[bundleIDs[0]]!.appendingPathComponent("Documents/state.bin"))
                    == Data("original-0".utf8),
                "missing bundle mapping leaves all destinations untouched"
            )
            try expectFailure("two bundle IDs cannot alias the same destination root") {
                _ = try WQPatchTransaction.apply(
                    project: project,
                    containerRoots: [
                        bundleIDs[0]: roots[bundleIDs[0]]!,
                        bundleIDs[1]: roots[bundleIDs[0]]!
                    ],
                    backupRoot: backups
                )
            }
            let appGroupID = "group.com.example.shared"
            let appGroupProject = makeMultiBundleProject(
                name: "Unsupported app group",
                bundleIDs: [appGroupID]
            )
            try expectFailure("App Group identifiers are not accepted as application destinations") {
                _ = try WQPatchTransaction.apply(
                    project: appGroupProject,
                    containerRoots: [appGroupID: roots[bundleIDs[0]]!],
                    backupRoot: backups
                )
            }

            try expectFailure("failure while applying the second bundle is propagated") {
                _ = try WQPatchTransaction.apply(
                    project: project,
                    containerRoots: roots,
                    backupRoot: backups,
                    beforeWrite: { if $0 == 1 { throw TestFailure.injected } }
                )
            }
            for (index, bundleID) in bundleIDs.enumerated() {
                let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                try check(
                    try Data(contentsOf: target) == Data("original-\(index)".utf8),
                    "failed multi-bundle apply rolls back destination \(index)"
                )
            }

            let inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "test.3105",
                backupRoots: [backups]
            )
            try check(
                inventory.count == 1
                    && inventory[0]["status"] as? String == "rolledBack"
                    && inventory[0]["integrity"] as? String == "valid",
                "rolled-back transaction preserves a valid independent backup inventory"
            )

            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoots: roots,
                backupRoot: backups
            )
            let wrongRoot = directory.appendingPathComponent("wrong-container", isDirectory: true)
            try FileManager.default.createDirectory(at: wrongRoot, withIntermediateDirectories: false)
            var wrongRoots = roots
            wrongRoots[bundleIDs[1]] = wrongRoot
            let mismatchedReport = try WQPatchTransaction.inspectInstallation(
                project: project,
                containerRoots: wrongRoots,
                backupRoots: [backups]
            )
            try check(
                mismatchedReport["state"] as? String == WQPatchInstallationState.recoveryRequired.rawValue,
                "one mismatched destination fingerprint reports recovery required"
            )
            try expectFailure("restore rejects one mismatched container fingerprint") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoots: wrongRoots,
                    backupRoot: backups
                )
            }
            for (index, bundleID) in bundleIDs.enumerated() {
                let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                try check(
                    try Data(contentsOf: target) == Data("patched-\(index)".utf8),
                    "fingerprint mismatch leaves destination \(index) unchanged"
                )
            }
            let transactionDirectory = receipt.journalURL.deletingLastPathComponent()
            try check(
                FileManager.default.fileExists(atPath: transactionDirectory.appendingPathComponent("original-0.bin").path)
                    && FileManager.default.fileExists(atPath: transactionDirectory.appendingPathComponent("original-1.bin").path),
                "fingerprint rejection preserves every original backup"
            )
            try expectFailure("interrupted joint restore is reported") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoots: roots,
                    backupRoot: backups,
                    beforeWrite: { if $0 == 0 { throw TestFailure.injected } }
                )
            }
            for (index, bundleID) in bundleIDs.enumerated() {
                let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                try check(
                    try Data(contentsOf: target) == Data("patched-\(index)".utf8),
                    "failed joint restore rolls destination \(index) back to its patched state"
                )
            }
            try check(
                FileManager.default.fileExists(atPath: transactionDirectory.appendingPathComponent("original-0.bin").path)
                    && FileManager.default.fileExists(atPath: transactionDirectory.appendingPathComponent("original-1.bin").path),
                "failed joint restore preserves original backups"
            )
            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoots: roots,
                backupRoot: backups
            )
        }
    }

    private static func testLegacyJournalRestore() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let target = root.appendingPathComponent("Documents/legacy.bin")
            try FileManager.default.createDirectory(
                at: target.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("legacy-original".utf8).write(to: target)
            let project = makeProject(name: "Legacy Journal", rules: [
                makeRule(path: "Documents/legacy.bin", replacement: Data("legacy-patched".utf8))
            ])
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            let v2 = try PropertyListDecoder().decode(
                TestJournal.self,
                from: Data(contentsOf: receipt.journalURL)
            )
            let legacy = LegacyJournal(
                schemaVersion: 1,
                transactionID: v2.transactionID,
                projectID: v2.projectID,
                bundleID: v2.bundleID,
                containerFingerprint: v2.containerFingerprint,
                createdAt: v2.createdAt,
                status: v2.status,
                records: v2.records.map {
                    LegacyJournalRecord(
                        ruleID: $0.ruleID,
                        relativePath: $0.relativePath,
                        originalExisted: $0.originalExisted,
                        originalBackup: $0.originalBackup,
                        originalDigest: $0.originalDigest,
                        originalMode: $0.originalMode,
                        replacementMode: $0.replacementMode,
                        replacementDigest: $0.replacementDigest,
                        recoveryFile: $0.recoveryFile,
                        recoveryMode: $0.recoveryMode
                    )
                },
                createdDirectories: v2.createdDirectoryTargets?.map(\.relativePath) ?? [],
                recoveryDirectoryName: v2.recoveryDirectoryName,
                restoreAttempts: v2.restoreAttempts
            )
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            try encoder.encode(legacy).write(to: receipt.journalURL, options: .atomic)

            try check(
                try WQPatchTransaction.validatedActiveReceipt(
                    projectID: project.id,
                    backupRoot: backups
                )?.transactionID == receipt.transactionID,
                "legacy single-bundle journal remains readable"
            )
            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(
                try Data(contentsOf: target) == Data("legacy-original".utf8),
                "legacy single-bundle journal restores its original file"
            )
        }
    }

    private static func testConcurrentMultiBundleApply() throws {
        try withTemporaryDirectory { directory in
            let bundleIDs = ["com.example.concurrent.one", "com.example.concurrent.two"]
            let project = makeMultiBundleProject(name: "Concurrent multi-bundle", bundleIDs: bundleIDs)
            let roots = Dictionary(uniqueKeysWithValues: bundleIDs.enumerated().map { index, identifier in
                (identifier, directory.appendingPathComponent("container-\(index)", isDirectory: true))
            })
            for (index, bundleID) in bundleIDs.enumerated() {
                let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                try FileManager.default.createDirectory(
                    at: target.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try Data("original-\(index)".utf8).write(to: target)
            }
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let resultLock = NSLock()
            var successes = 0
            var failures = 0
            DispatchQueue.concurrentPerform(iterations: 2) { _ in
                do {
                    _ = try WQPatchTransaction.apply(
                        project: project,
                        containerRoots: roots,
                        backupRoot: backups
                    )
                    resultLock.lock()
                    successes += 1
                    resultLock.unlock()
                } catch {
                    resultLock.lock()
                    failures += 1
                    resultLock.unlock()
                }
            }
            try check(successes == 1 && failures == 1, "concurrent apply produces one transaction only")
            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoots: roots,
                backupRoot: backups
            )
        }
    }

    private static func testMultiBundleInterruptedApplyRecovery() throws {
        try withTemporaryDirectory { directory in
            let bundleIDs = ["com.example.interrupted.one", "com.example.interrupted.two"]
            let projectID = UUID(uuidString: "EC40EAB7-7A31-4B10-AC5C-4489ACB61CF1")!
            let project = makeMultiBundleProject(
                id: projectID,
                name: "Interrupted multi-bundle",
                bundleIDs: bundleIDs
            )
            let roots = Dictionary(uniqueKeysWithValues: bundleIDs.enumerated().map { index, identifier in
                (identifier, directory.appendingPathComponent("container-\(index)", isDirectory: true))
            })
            for (index, bundleID) in bundleIDs.enumerated() {
                let target = roots[bundleID]!.appendingPathComponent("Documents/state.bin")
                try FileManager.default.createDirectory(
                    at: target.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try Data("original-\(index)".utf8).write(to: target)
            }
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let child = Process()
            child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
            child.arguments = [
                "--crash-after-first-multi-bundle-replacement",
                roots[bundleIDs[0]]!.path,
                roots[bundleIDs[1]]!.path,
                backups.path
            ]
            try child.run()
            child.waitUntilExit()
            try check(
                child.terminationReason == .exit && child.terminationStatus == 87,
                "child stopped after the first destination replacement"
            )
            let firstAfterCrash = try Data(
                contentsOf: roots[bundleIDs[0]]!.appendingPathComponent("Documents/state.bin")
            )
            let secondAfterCrash = try Data(
                contentsOf: roots[bundleIDs[1]]!.appendingPathComponent("Documents/state.bin")
            )
            try check(
                firstAfterCrash == Data("patched-0".utf8)
                    && secondAfterCrash == Data("original-1".utf8),
                "interrupted joint apply leaves evidence of exactly one replacement"
            )
            let interrupted = try WQPatchTransaction.inspectInstallation(
                project: project,
                containerRoots: roots,
                backupRoots: [backups]
            )
            try check(
                interrupted["state"] as? String == WQPatchInstallationState.recoveryRequired.rawValue,
                "interrupted multi-bundle journal reports recovery required"
            )
            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoots: roots,
                backupRoot: backups
            )
            for (index, bundleID) in bundleIDs.enumerated() {
                try check(
                    try Data(contentsOf: roots[bundleID]!.appendingPathComponent("Documents/state.bin"))
                        == Data("original-\(index)".utf8),
                    "recovery restores interrupted destination \(index)"
                )
            }
        }
    }

    private static func testApplyTwiceAndRestore() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let target = root.appendingPathComponent("Documents/config.bin")
            try FileManager.default.createDirectory(at: target.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try Data("original".utf8).write(to: target)
            let project = makeProject(name: "Apply", rules: [
                makeRule(path: "Documents/config.bin", replacement: Data("patched".utf8))
            ])
            let receipt = try WQPatchTransaction.apply(project: project, containerRoot: root, backupRoot: backups)
            try check(try Data(contentsOf: target) == Data("patched".utf8), "apply writes replacement bytes")
            try expectFailure("second apply is rejected") {
                _ = try WQPatchTransaction.apply(project: project, containerRoot: root, backupRoot: backups)
            }
            try WQPatchTransaction.restore(projectID: project.id, containerRoot: root, backupRoot: backups)
            try check(try Data(contentsOf: target) == Data("original".utf8), "restore writes original bytes")
            try check(FileManager.default.fileExists(
                atPath: receipt.journalURL.deletingLastPathComponent().appendingPathComponent("original-0.bin").path
            ), "original backup remains after successful restore")
        }
    }

    private static func testIndividualRuleTransactions() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let firstTarget = root.appendingPathComponent("Documents/first.bin")
            let secondTarget = root.appendingPathComponent("Documents/second.bin")
            try FileManager.default.createDirectory(
                at: firstTarget.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("original-first".utf8).write(to: firstTarget)
            try Data("original-second".utf8).write(to: secondTarget)
            let firstRule = makeRule(path: "Documents/first.bin", replacement: Data("patched-first".utf8))
            let secondRule = makeRule(path: "Documents/second.bin", replacement: Data("patched-second".utf8))
            let project = makeProject(name: "Rule operations", rules: [firstRule, secondRule])

            let firstReceipt = try WQPatchTransaction.applyRule(
                project: project,
                ruleID: firstRule.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(try Data(contentsOf: firstTarget) == firstRule.replacementData,
                      "individual rule apply writes only its declared replacement")
            try check(try Data(contentsOf: secondTarget) == Data("original-second".utf8),
                      "individual rule apply leaves other patch targets unchanged")
            var status = try WQPatchTransaction.inspectInstallation(
                project: project,
                containerRoots: [bundleID: root],
                backupRoots: [backups]
            )
            try check(status["state"] as? String == "partially_applied",
                      "installation inspection recognizes a partial set of individual rule operations")

            let secondReceipt = try WQPatchTransaction.applyRule(
                project: project,
                ruleID: secondRule.id,
                containerRoot: root,
                backupRoot: backups
            )
            status = try WQPatchTransaction.inspectInstallation(
                project: project,
                containerRoots: [bundleID: root],
                backupRoots: [backups]
            )
            try check(status["state"] as? String == "installed",
                      "installation inspection recognizes all individual rule transactions")
            let inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "fixture.3105",
                backupRoots: [backups]
            )
            let ruleIDs = Set(inventory.compactMap { $0["sourceRuleID"] as? String })
            try check(ruleIDs == Set([firstRule.id.uuidString, secondRule.id.uuidString]),
                      "backup inventory retains each source rule identity")

            try WQPatchTransaction.restoreRule(
                projectID: project.id,
                ruleID: firstRule.id,
                bundleID: firstRule.bundleID,
                relativePath: firstRule.relativePath,
                containerRoot: root,
                backupRoot: backups
            )
            try check(try Data(contentsOf: firstTarget) == Data("original-first".utf8),
                      "restoring one rule restores only its own original")
            try check(try Data(contentsOf: secondTarget) == secondRule.replacementData,
                      "restoring one rule does not affect a different rule transaction")
            try WQPatchTransaction.restoreRule(
                project: project,
                ruleID: secondRule.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(try Data(contentsOf: secondTarget) == Data("original-second".utf8),
                      "second individual rule restores from its own backup")
            try check(firstReceipt.projectID == secondReceipt.projectID,
                      "individual transactions remain associated with the same patch")
        }
    }

    private static func testRuleRestoreAfterWorkspaceFileRemoval() throws {
        try withTemporaryDirectory { directory in
            let patchesRoot = directory.appendingPathComponent("Patches", isDirectory: true)
            let containerRoot = directory.appendingPathComponent("container", isDirectory: true)
            let backupRoot = directory.appendingPathComponent("backups", isDirectory: true)
            let firstRule = makeRule(
                path: "Documents/removed-from-workspace.bin",
                replacement: Data("patched".utf8)
            )
            let remainingRule = makeRule(
                path: "Documents/remaining-in-workspace.bin",
                replacement: Data("other".utf8)
            )
            let project = makeProject(
                name: "Removed Workspace Rule",
                rules: [firstRule, remainingRule]
            )
            guard let workspace = try WQPatchWorkspaceStore.create(
                for: project,
                patchesRoot: patchesRoot
            ) else {
                throw TestFailure.assertion("Workspace creation returned no location")
            }

            let target = containerRoot.appendingPathComponent(firstRule.relativePath)
            try FileManager.default.createDirectory(
                at: target.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("original".utf8).write(to: target)
            _ = try WQPatchTransaction.applyRule(
                project: project,
                ruleID: firstRule.id,
                containerRoot: containerRoot,
                backupRoot: backupRoot
            )

            let workspaceFile = workspace
                .appendingPathComponent(firstRule.bundleID, isDirectory: true)
                .appendingPathComponent(firstRule.relativePath)
            try FileManager.default.removeItem(at: workspaceFile)
            let snapshot = try WQPatchWorkspaceStore.snapshot(
                baseProject: project,
                workspaceURL: workspace
            )
            try check(
                !snapshot.rules.contains(where: { $0.id == firstRule.id })
                    && snapshot.rules.contains(where: { $0.id == remainingRule.id }),
                "physical Workspace deletion removes the rule from its snapshot"
            )

            try WQPatchTransaction.restoreRule(
                projectID: project.id,
                ruleID: firstRule.id,
                bundleID: firstRule.bundleID,
                relativePath: firstRule.relativePath,
                containerRoot: containerRoot,
                backupRoot: backupRoot
            )
            try check(
                try Data(contentsOf: target) == Data("original".utf8),
                "journal restores a rule after its Workspace file is physically deleted"
            )
        }
    }

    private static func testIndividualRuleFailuresAndRecovery() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let missingRoot = directory.appendingPathComponent("missing-container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let target = root.appendingPathComponent("Documents/target.bin")
            try FileManager.default.createDirectory(
                at: target.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("original".utf8).write(to: target)
            let rule = makeRule(path: "Documents/target.bin", replacement: Data("patched".utf8))
            let project = makeProject(name: "Rule failure", rules: [rule])

            try expectFailure("unknown rule IDs cannot be applied") {
                _ = try WQPatchTransaction.applyRule(
                    project: project,
                    ruleID: UUID(),
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            try expectFailure("missing destination is rejected before modification") {
                _ = try WQPatchTransaction.applyRule(
                    project: project,
                    ruleID: rule.id,
                    containerRoot: missingRoot,
                    backupRoot: backups
                )
            }
            try check(try Data(contentsOf: target) == Data("original".utf8),
                      "invalid rule and destination leave the authorized target unchanged")

            try expectFailure("injected individual apply failure rolls back") {
                _ = try WQPatchTransaction.applyRule(
                    project: project,
                    ruleID: rule.id,
                    containerRoot: root,
                    backupRoot: backups,
                    beforeWrite: { _ in throw TestFailure.injected }
                )
            }
            try check(try Data(contentsOf: target) == Data("original".utf8),
                      "failed individual apply leaves no unregistered replacement")

            let receipt = try WQPatchTransaction.applyRule(
                project: project,
                ruleID: rule.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(try Data(contentsOf: target) == rule.replacementData,
                      "valid individual rule operation applies after a failed preflight")
            try expectFailure("a different rule cannot claim this transaction's backup") {
                try WQPatchTransaction.restoreRule(
                    projectID: project.id,
                    ruleID: UUID(),
                    bundleID: rule.bundleID,
                    relativePath: rule.relativePath,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            let backupURL = receipt.journalURL.deletingLastPathComponent()
                .appendingPathComponent("original-0.bin")
            try Data("corrupt backup".utf8).write(to: backupURL)
            try expectFailure("corrupt individual backup prevents restoration") {
                try WQPatchTransaction.restoreRule(
                    project: project,
                    ruleID: rule.id,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            try check(try Data(contentsOf: target) == rule.replacementData,
                      "invalid backup does not overwrite the current target")
            try check(FileManager.default.fileExists(atPath: receipt.journalURL.path),
                      "corrupt backup evidence remains available for recovery")
        }
    }

    private static func testConcurrentRuleApply() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let target = root.appendingPathComponent("Documents/concurrent.bin")
            try FileManager.default.createDirectory(
                at: target.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("original".utf8).write(to: target)
            let rule = makeRule(path: "Documents/concurrent.bin", replacement: Data("patched".utf8))
            let project = makeProject(name: "Concurrent rule", rules: [rule])
            let lock = NSLock()
            var successes = 0
            var failures = 0
            DispatchQueue.concurrentPerform(iterations: 2) { _ in
                do {
                    _ = try WQPatchTransaction.applyRule(
                        project: project,
                        ruleID: rule.id,
                        containerRoot: root,
                        backupRoot: backups
                    )
                    lock.lock()
                    successes += 1
                    lock.unlock()
                } catch {
                    lock.lock()
                    failures += 1
                    lock.unlock()
                }
            }
            try check(successes == 1 && failures == 1,
                      "concurrent operations for one rule create one transaction only")
            try WQPatchTransaction.restoreRule(
                project: project,
                ruleID: rule.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(try Data(contentsOf: target) == Data("original".utf8),
                      "the winning individual transaction remains safely restorable")
        }
    }

    private static func testRuleInspectionPrivacyBoundary() throws {
        try withTemporaryDirectory { directory in
            let rule = makeRule(path: "Documents/private.bin", replacement: Data("secret".utf8))
            let project = makeProject(name: "Private Rule Metadata", rules: [rule])
            let packageURL = directory.appendingPathComponent("private.3105pass")
            try WQPatchCodec.encode(project: project, password: "passphrase").write(to: packageURL)
            var error: NSError?
            let hiddenRules = WQPatchManager.patchRules(
                path: packageURL.path,
                password: "passphrase",
                error: &error
            )
            try check(hiddenRules.map { _ in false } ?? true,
                      "protected imports without a Workspace cannot expose patch rules")
            try check(error?.localizedDescription.contains(project.name) == false
                          && error?.localizedDescription.contains(rule.relativePath) == false,
                      "privacy-boundary errors do not disclose protected patch metadata")

            let localPackage = try WQPatchPackageStore.createPackage(
                for: project,
                password: "passphrase",
                in: directory.appendingPathComponent("local", isDirectory: true)
            )
            error = nil
            let visibleRules = WQPatchManager.patchRules(
                path: localPackage.path,
                password: "passphrase",
                error: &error
            )
            try check(visibleRules?.count == 1
                          && visibleRules?.first?["ruleID"] as? String == rule.id.uuidString
                          && visibleRules?.first?["relativePath"] as? String == rule.relativePath,
                      "a password-validated local Workspace exposes its own rule metadata")
            let targetRoot = directory.appendingPathComponent("wrong-bundle-container", isDirectory: true)
            let target = targetRoot.appendingPathComponent(rule.relativePath)
            try FileManager.default.createDirectory(
                at: target.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("unchanged".utf8).write(to: target)
            error = nil
            let appliedToWrongBundle = WQPatchManager.applyPatchRule(
                path: localPackage.path,
                ruleID: rule.id.uuidString,
                bundleID: "com.example.wrong",
                container: targetRoot.path,
                password: "passphrase",
                error: &error
            )
            let targetAfterRejectedApply = try Data(contentsOf: target)
            try check(!appliedToWrongBundle && error != nil
                          && targetAfterRejectedApply == Data("unchanged".utf8),
                      "a rule cannot be applied under a different bundle identifier")
        }
    }

    private static func testValidatedJournalInspection() throws {
        try withTemporaryDirectory { directory in
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let firstRoot = directory.appendingPathComponent("first-container", isDirectory: true)
            let firstTarget = firstRoot.appendingPathComponent("Documents/state.bin")
            try FileManager.default.createDirectory(
                at: firstTarget.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("original".utf8).write(to: firstTarget)
            let first = makeProject(name: "Journal Status", rules: [
                makeRule(path: "Documents/state.bin", replacement: Data("patched".utf8))
            ])
            let receipt = try WQPatchTransaction.apply(
                project: first,
                containerRoot: firstRoot,
                backupRoot: backups
            )
            try check(
                try WQPatchTransaction.validatedActiveReceipt(
                    projectID: first.id,
                    backupRoot: backups
                )?.transactionID == receipt.transactionID,
                "validated journal inspection identifies a valid applied transaction"
            )
            try WQPatchTransaction.restore(
                projectID: first.id,
                containerRoot: firstRoot,
                backupRoot: backups
            )
            try check(
                try WQPatchTransaction.validatedActiveReceipt(
                    projectID: first.id,
                    backupRoot: backups
                ) == nil,
                "a historical restored journal is not reported as active"
            )

            let corruptRoot = directory.appendingPathComponent("corrupt-container", isDirectory: true)
            let corruptBackups = directory.appendingPathComponent("corrupt-backups", isDirectory: true)
            try FileManager.default.createDirectory(at: corruptRoot, withIntermediateDirectories: false)
            let corruptProject = makeProject(name: "Corrupt Journal", rules: [
                makeRule(path: "Documents/file.bin", replacement: Data("new".utf8))
            ])
            let corruptReceipt = try WQPatchTransaction.apply(
                project: corruptProject,
                containerRoot: corruptRoot,
                backupRoot: corruptBackups
            )
            try Data("not a plist".utf8).write(
                to: corruptReceipt.journalURL,
                options: .atomic
            )
            let corruptStatus = try WQPatchTransaction.inspectInstallation(
                project: corruptProject,
                containerRoot: corruptRoot,
                backupRoots: [corruptBackups]
            )
            try check(
                corruptStatus["state"] as? String == WQPatchInstallationState.recoveryRequired.rawValue,
                "corrupt journal is exposed as recovery pending"
            )
            try expectFailure("corrupt journal is not treated as an absent patch") {
                _ = try WQPatchTransaction.validatedActiveReceipt(
                    projectID: corruptProject.id,
                    backupRoot: corruptBackups
                )
            }
            try expectFailure("corrupt journal cannot trigger unsafe restoration") {
                try WQPatchTransaction.restore(
                    projectID: corruptProject.id,
                    containerRoot: corruptRoot,
                    backupRoot: corruptBackups
                )
            }
            try check(
                try Data(contentsOf: corruptRoot.appendingPathComponent("Documents/file.bin")) == Data("new".utf8),
                "corrupt journal preserves patched target and recovery evidence"
            )

            let incompleteRoot = directory.appendingPathComponent("incomplete-container", isDirectory: true)
            let incompleteBackups = directory.appendingPathComponent("incomplete-backups", isDirectory: true)
            try FileManager.default.createDirectory(at: incompleteRoot, withIntermediateDirectories: false)
            let incompleteProject = makeProject(name: "Incomplete Journal", rules: [
                makeRule(path: "Documents/file.bin", replacement: Data("new".utf8))
            ])
            let incompleteReceipt = try WQPatchTransaction.apply(
                project: incompleteProject,
                containerRoot: incompleteRoot,
                backupRoot: incompleteBackups
            )
            try FileManager.default.removeItem(at: incompleteReceipt.journalURL)
            let incompleteStatus = try WQPatchTransaction.inspectInstallation(
                project: incompleteProject,
                containerRoot: incompleteRoot,
                backupRoots: [incompleteBackups]
            )
            try check(
                incompleteStatus["state"] as? String == WQPatchInstallationState.recoveryRequired.rawValue,
                "missing journal is exposed as recovery pending"
            )
            try expectFailure("missing journal in a transaction directory requires recovery") {
                _ = try WQPatchTransaction.validatedActiveReceipt(
                    projectID: incompleteProject.id,
                    backupRoot: incompleteBackups
                )
            }
            try expectFailure("missing journal cannot trigger unsafe restoration") {
                try WQPatchTransaction.restore(
                    projectID: incompleteProject.id,
                    containerRoot: incompleteRoot,
                    backupRoot: incompleteBackups
                )
            }
            try check(
                try Data(contentsOf: incompleteRoot.appendingPathComponent("Documents/file.bin")) == Data("new".utf8),
                "incomplete transaction preserves patched target"
            )

            let inconsistentRoot = directory.appendingPathComponent("inconsistent-container", isDirectory: true)
            let inconsistentBackups = directory.appendingPathComponent("inconsistent-backups", isDirectory: true)
            let inconsistentTarget = inconsistentRoot.appendingPathComponent("Documents/file.bin")
            try FileManager.default.createDirectory(
                at: inconsistentTarget.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("old".utf8).write(to: inconsistentTarget)
            let inconsistentProject = makeProject(name: "Inconsistent Journal", rules: [
                makeRule(path: "Documents/file.bin", replacement: Data("new".utf8))
            ])
            let inconsistentReceipt = try WQPatchTransaction.apply(
                project: inconsistentProject,
                containerRoot: inconsistentRoot,
                backupRoot: inconsistentBackups
            )
            var inconsistentJournal = try PropertyListDecoder().decode(
                TestJournal.self,
                from: Data(contentsOf: inconsistentReceipt.journalURL)
            )
            inconsistentJournal.records.append(inconsistentJournal.records[0])
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            try encoder.encode(inconsistentJournal).write(
                to: inconsistentReceipt.journalURL,
                options: .atomic
            )
            let inconsistentStatus = try WQPatchTransaction.inspectInstallation(
                project: inconsistentProject,
                containerRoot: inconsistentRoot,
                backupRoots: [inconsistentBackups]
            )
            try check(
                inconsistentStatus["state"] as? String == WQPatchInstallationState.recoveryRequired.rawValue,
                "inconsistent duplicate records report recovery required"
            )
            try expectFailure("duplicate journal records cannot trigger restoration") {
                try WQPatchTransaction.restore(
                    projectID: inconsistentProject.id,
                    containerRoot: inconsistentRoot,
                    backupRoot: inconsistentBackups
                )
            }
            try check(
                try Data(contentsOf: inconsistentTarget) == Data("new".utf8),
                "inconsistent journal preserves the target and evidence"
            )
        }
    }

    private static func testInstallationStatusInspection() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let firstTarget = root.appendingPathComponent("Documents/first.bin")
            let secondTarget = root.appendingPathComponent("Documents/second.bin")
            try FileManager.default.createDirectory(
                at: firstTarget.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("original-first".utf8).write(to: firstTarget)
            try Data("original-second".utf8).write(to: secondTarget)
            let project = makeProject(name: "Installed Status", rules: [
                makeRule(path: "Documents/first.bin", replacement: Data("patched-first".utf8)),
                makeRule(path: "Documents/second.bin", replacement: Data("patched-second".utf8))
            ])
            func state() throws -> String? {
                try WQPatchTransaction.inspectInstallation(
                    project: project,
                    containerRoot: root,
                    backupRoots: [backups]
                )["state"] as? String
            }
            try check(
                try state() == WQPatchInstallationState.notInstalled.rawValue,
                "filesystem originals with no transaction are not installed"
            )
            _ = try WQPatchTransaction.apply(project: project, containerRoot: root, backupRoot: backups)
            try check(
                try state() == WQPatchInstallationState.installed.rawValue,
                "all journaled replacement digests report installed"
            )
            try Data("original-first".utf8).write(to: firstTarget, options: .atomic)
            try check(
                try state() == WQPatchInstallationState.partiallyApplied.rawValue,
                "a mix of exact originals and replacements reports partial application"
            )
            try Data("external-change".utf8).write(to: secondTarget, options: .atomic)
            try check(
                try state() == WQPatchInstallationState.modified.rawValue,
                "content differing from both patch and original reports modified"
            )
            try Data("patched-second".utf8).write(to: secondTarget, options: .atomic)
            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(
                try state() == WQPatchInstallationState.notInstalled.rawValue,
                "restored filesystem contents report not installed"
            )

            let missingJournalRoot = directory.appendingPathComponent("missing-journal-container")
            let missingJournalBackups = directory.appendingPathComponent("missing-journal-backups")
            try FileManager.default.createDirectory(
                at: missingJournalRoot.appendingPathComponent("Documents", isDirectory: true),
                withIntermediateDirectories: true
            )
            try Data("patched-first".utf8).write(
                to: missingJournalRoot.appendingPathComponent("Documents/first.bin")
            )
            let missingJournalProject = makeProject(name: "Journal Missing", rules: [
                makeRule(path: "Documents/first.bin", replacement: Data("patched-first".utf8))
            ])
            let orphanedFiles = try WQPatchTransaction.inspectInstallation(
                project: missingJournalProject,
                containerRoot: missingJournalRoot,
                backupRoots: [missingJournalBackups]
            )
            try check(
                orphanedFiles["state"] as? String == WQPatchInstallationState.recoveryRequired.rawValue,
                "matching replacement bytes without an active receipt require recovery"
            )
        }
    }

    private static func testNewDirectoriesAreRemovedOnRestore() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let project = makeProject(name: "New Directories", rules: [
                makeRule(path: "Library/New/Nested/file.bin", replacement: Data("new".utf8))
            ])
            _ = try WQPatchTransaction.apply(project: project, containerRoot: root, backupRoot: backups)
            let target = root.appendingPathComponent("Library/New/Nested/file.bin")
            try check(try Data(contentsOf: target) == Data("new".utf8), "apply creates missing parent directories")
            try WQPatchTransaction.restore(projectID: project.id, containerRoot: root, backupRoot: backups)
            try check(!FileManager.default.fileExists(atPath: target.path), "restore removes newly added file")
            try check(!FileManager.default.fileExists(atPath: root.appendingPathComponent("Library").path),
                      "restore removes empty directories it created")
        }
    }

    private static func testCrossProjectTargetCollision() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let first = makeProject(name: "First", rules: [
                makeRule(path: "Documents/shared.bin", replacement: Data("first".utf8))
            ])
            let second = makeProject(name: "Second", rules: [
                makeRule(path: "Documents/shared.bin", replacement: Data("second".utf8))
            ])
            _ = try WQPatchTransaction.apply(project: first, containerRoot: root, backupRoot: backups)
            try expectFailure("another active patch cannot claim the same target") {
                _ = try WQPatchTransaction.apply(project: second, containerRoot: root, backupRoot: backups)
            }
            try WQPatchTransaction.restore(projectID: first.id, containerRoot: root, backupRoot: backups)
        }
    }

    private static func testExternalModificationIsRejected() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let target = root.appendingPathComponent("Documents/external.bin")
            try FileManager.default.createDirectory(at: target.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try Data("original".utf8).write(to: target)
            let project = makeProject(name: "External Change", rules: [
                makeRule(path: "Documents/external.bin", replacement: Data("patched".utf8))
            ])
            let receipt = try WQPatchTransaction.apply(project: project, containerRoot: root, backupRoot: backups)
            try Data("external".utf8).write(to: target)
            try expectFailure("restore rejects external target modifications") {
                try WQPatchTransaction.restore(projectID: project.id, containerRoot: root, backupRoot: backups)
            }
            try check(try Data(contentsOf: target) == Data("external".utf8),
                      "external modification is not overwritten")
            try check(FileManager.default.fileExists(
                atPath: receipt.journalURL.deletingLastPathComponent().appendingPathComponent("original-0.bin").path
            ), "backup is preserved after rejected restore")
        }
    }

    private static func testApplyFailureRollsBack() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let firstTarget = root.appendingPathComponent("Documents/first.bin")
            let secondTarget = root.appendingPathComponent("Documents/second.bin")
            try FileManager.default.createDirectory(at: firstTarget.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try Data("old-first".utf8).write(to: firstTarget)
            try Data("old-second".utf8).write(to: secondTarget)
            let project = makeProject(name: "Apply Rollback", rules: [
                makeRule(path: "Documents/first.bin", replacement: Data("new-first".utf8)),
                makeRule(path: "Documents/second.bin", replacement: Data("new-second".utf8))
            ])
            try expectFailure("injected second write failure propagates") {
                _ = try WQPatchTransaction.apply(
                    project: project,
                    containerRoot: root,
                    backupRoot: backups,
                    beforeWrite: { if $0 == 1 { throw TestFailure.injected } }
                )
            }
            try check(try Data(contentsOf: firstTarget) == Data("old-first".utf8),
                      "failed apply rolls back first replacement")
            try check(try Data(contentsOf: secondTarget) == Data("old-second".utf8),
                      "failed apply preserves second original")
        }
    }

    private static func testInterruptedApplyRecoversAfterRestart() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let documents = root.appendingPathComponent("Documents", isDirectory: true)
            try FileManager.default.createDirectory(at: documents, withIntermediateDirectories: true)
            let firstTarget = documents.appendingPathComponent("first.bin")
            let secondTarget = documents.appendingPathComponent("second.bin")
            try Data("old-first".utf8).write(to: firstTarget)
            try Data("old-second".utf8).write(to: secondTarget)

            let child = Process()
            child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
            child.arguments = [
                "--crash-after-first-replacement",
                root.path,
                backups.path
            ]
            try child.run()
            child.waitUntilExit()
            try check(
                child.terminationReason == .exit && child.terminationStatus == 86,
                "child process stopped after its first replacement"
            )
            try check(
                try Data(contentsOf: firstTarget) == Data("new-first".utf8),
                "the interrupted transaction persisted its first replacement"
            )
            try check(
                try Data(contentsOf: secondTarget) == Data("old-second".utf8),
                "the interrupted transaction left its second target unchanged"
            )

            let projectID = UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!
            try WQPatchTransaction.restore(
                projectID: projectID,
                containerRoot: root,
                backupRoot: backups
            )
            try check(
                try Data(contentsOf: firstTarget) == Data("old-first".utf8),
                "restart recovery rolls back the first replacement"
            )
            try check(
                try Data(contentsOf: secondTarget) == Data("old-second".utf8),
                "restart recovery preserves the second original"
            )
        }
    }

    private static func crashAfterFirstReplacement(
        containerRoot: URL,
        backupRoot: URL
    ) throws {
        let projectID = UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!
        let project = makeProject(id: projectID, name: "Interrupted Apply", rules: [
            makeRule(path: "Documents/first.bin", replacement: Data("new-first".utf8)),
            makeRule(path: "Documents/second.bin", replacement: Data("new-second".utf8))
        ])
        _ = try WQPatchTransaction.apply(
            project: project,
            containerRoot: containerRoot,
            backupRoot: backupRoot,
            beforeWrite: { if $0 == 1 { Darwin._exit(86) } }
        )
        throw TestFailure.assertion("child process unexpectedly completed the transaction")
    }

    private static func crashAfterFirstMultiBundleReplacement(
        firstRoot: URL,
        secondRoot: URL,
        backupRoot: URL
    ) throws {
        let bundleIDs = ["com.example.interrupted.one", "com.example.interrupted.two"]
        let projectID = UUID(uuidString: "EC40EAB7-7A31-4B10-AC5C-4489ACB61CF1")!
        let project = makeMultiBundleProject(
            id: projectID,
            name: "Interrupted multi-bundle",
            bundleIDs: bundleIDs
        )
        _ = try WQPatchTransaction.apply(
            project: project,
            containerRoots: [
                bundleIDs[0]: firstRoot,
                bundleIDs[1]: secondRoot
            ],
            backupRoot: backupRoot,
            beforeWrite: { if $0 == 1 { Darwin._exit(87) } }
        )
        throw TestFailure.assertion("child process unexpectedly completed the multi-bundle transaction")
    }

    private static func testRestoreFailurePreservesBackups() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let firstTarget = root.appendingPathComponent("Documents/first.bin")
            let secondTarget = root.appendingPathComponent("Documents/second.bin")
            try FileManager.default.createDirectory(at: firstTarget.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try Data("old-first".utf8).write(to: firstTarget)
            try Data("old-second".utf8).write(to: secondTarget)
            let project = makeProject(name: "Restore Rollback", rules: [
                makeRule(path: "Documents/first.bin", replacement: Data("new-first".utf8)),
                makeRule(path: "Documents/second.bin", replacement: Data("new-second".utf8))
            ])
            let receipt = try WQPatchTransaction.apply(project: project, containerRoot: root, backupRoot: backups)
            try expectFailure("injected restore failure propagates") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoot: root,
                    backupRoot: backups,
                    beforeWrite: { if $0 == 0 { throw TestFailure.injected } }
                )
            }
            try check(try Data(contentsOf: firstTarget) == Data("new-first".utf8),
                      "failed restore rolls files back to applied state")
            try check(try Data(contentsOf: secondTarget) == Data("new-second".utf8),
                      "failed restore preserves second replacement")
            let transactionDirectory = receipt.journalURL.deletingLastPathComponent()
            try check(FileManager.default.fileExists(atPath: transactionDirectory.appendingPathComponent("original-0.bin").path)
                      && FileManager.default.fileExists(atPath: transactionDirectory.appendingPathComponent("original-1.bin").path),
                      "original backups remain after failed restore")

            try WQPatchTransaction.restore(projectID: project.id, containerRoot: root, backupRoot: backups)
            try check(try Data(contentsOf: firstTarget) == Data("old-first".utf8),
                      "retry restores first original")
            try check(try Data(contentsOf: secondTarget) == Data("old-second".utf8),
                      "retry restores second original")
        }
    }

    private static func makeProject(
        id: UUID = UUID(),
        name: String,
        isPrivate: Bool = false,
        rules: [WQPatchRule]
    ) -> WQPatchProject {
        let now = Date()
        return WQPatchProject(
            id: id,
            name: name,
            author: "Test Author",
            isPrivate: isPrivate,
            createdAt: now,
            updatedAt: now,
            bundleIdentifiers: [bundleID],
            directories: [],
            rules: rules
        )
    }

    private static func makeMultiBundleProject(
        id: UUID = UUID(),
        name: String,
        bundleIDs: [String]
    ) -> WQPatchProject {
        let now = Date()
        return WQPatchProject(
            id: id,
            name: name,
            author: "Test Author",
            isPrivate: false,
            createdAt: now,
            updatedAt: now,
            bundleIdentifiers: bundleIDs,
            directories: [],
            rules: bundleIDs.enumerated().map { index, identifier in
                WQPatchRule(
                    id: UUID(),
                    bundleID: identifier,
                    relativePath: "Documents/state.bin",
                    replacementFilename: "state.bin",
                    replacementData: Data("patched-\(index)".utf8)
                )
            }
        )
    }

    private static func makeRule(path: String, replacement: Data) -> WQPatchRule {
        WQPatchRule(
            id: UUID(),
            bundleID: bundleID,
            relativePath: path,
            replacementFilename: URL(fileURLWithPath: path).lastPathComponent,
            replacementData: replacement
        )
    }

    private static func decodeEnvelope(_ package: Data) throws -> TestEnvelope {
        try PropertyListDecoder().decode(
            TestEnvelope.self,
            from: Data(package.dropFirst(WQPatchCodec.magic.count))
        )
    }

    private static func encodeEnvelope(_ envelope: TestEnvelope) throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        var package = WQPatchCodec.magic
        package.append(try encoder.encode(envelope))
        return package
    }

    private static func decodePayload(_ envelope: TestEnvelope, contentKey: Data) throws -> TestPayload {
        let aad = Data("3105PATCH/v\(envelope.schemaVersion)/payload/\(envelope.packageID.uuidString)".utf8)
        let sealedBox = try AES.GCM.SealedBox(combined: envelope.encryptedPayload)
        let clearText = try AES.GCM.open(
            sealedBox,
            using: SymmetricKey(data: contentKey),
            authenticating: aad
        )
        return try PropertyListDecoder().decode(TestPayload.self, from: clearText)
    }

    private static func withTemporaryDirectory(_ body: (URL) throws -> Void) throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("WQPatchTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        try body(directory)
    }

    private static func expectFailure(_ description: String, _ operation: () throws -> Void) throws {
        do {
            try operation()
        } catch {
            return
        }
        throw TestFailure.assertion("expected failure: \(description)")
    }

    private static func check(_ condition: Bool, _ description: String) throws {
        guard condition else { throw TestFailure.assertion(description) }
    }
}
