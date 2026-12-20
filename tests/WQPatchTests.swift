import Foundation
import CryptoKit
import Darwin
import Dispatch

private enum TestFailure: Error {
    case assertion(String)
    case injected
}

private final class TestJournalKeyStore: WQPatchJournalKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storedKey: Data?
    private var readError: Error?
    private var createError: Error?
    private var readCount = 0
    private var createCount = 0
    private let generatedKey: Data

    init(key: Data? = nil, generatedKey: Data = Data(repeating: 0x5a, count: 32)) {
        storedKey = key
        self.generatedKey = generatedKey
    }

    func setReadError(_ error: Error?) {
        lock.lock()
        readError = error
        lock.unlock()
    }

    func setCreateError(_ error: Error?) {
        lock.lock()
        createError = error
        lock.unlock()
    }

    func setKeyForTesting(_ key: Data?) {
        lock.lock()
        storedKey = key
        lock.unlock()
    }

    var counts: (reads: Int, creates: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (readCount, createCount)
    }

    func readKey() throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        readCount += 1
        if let error = readError { throw error }
        guard let key = storedKey else { throw WQPatchError.journalKeyMissing }
        return key
    }

    func createKeyIfAbsent() throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        createCount += 1
        if let error = createError { throw error }
        if let key = storedKey { return key }
        storedKey = generatedKey
        return generatedKey
    }
}

private final class TestDataCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [Data] = []

    func append(_ value: Data) {
        lock.lock()
        storage.append(value)
        lock.unlock()
    }

    var values: [Data] {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }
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

private struct TestDirectoryIdentity: Codable, Equatable {
    let device: UInt64
    let inode: UInt64
}

private struct TestDirectoryPlanEntry: Codable {
    let bundleID: String
    let relativePath: String
    let preexistingIdentity: TestDirectoryIdentity?
}

private struct TestCreatedDirectory: Codable {
    let bundleID: String
    let relativePath: String
    let identity: TestDirectoryIdentity
}

private struct TestRestoreAttempt: Codable {
    let attemptedAt: Date
    let result: String
}

private struct TestJournal: Codable {
    let schemaVersion: Int
    var transactionID: UUID
    let projectID: UUID
    var bundleID: String
    let containerFingerprint: Data
    let createdAt: Date
    var status: TestJournalStatus
    var records: [TestJournalRecord]
    var createdDirectories: [String]
    var recoveryDirectoryName: String?
    var restoreAttempts: [TestRestoreAttempt]?
    var bundleIdentifiers: [String]?
    let containerFingerprints: [String: Data]?
    var createdDirectoryTargets: [TestJournalTarget]?
    var declaredDirectoryTargets: [TestJournalTarget]? = nil
    var directoryPlan: [TestDirectoryPlanEntry]? = nil
    var createdDirectoryIdentities: [TestCreatedDirectory]? = nil
    var integrityTag: Data? = nil
    var pendingDirectoryTarget: TestJournalTarget? = nil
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
    private static let testIntegrityKey = Data(SHA256.hash(
        data: Data("WQPatch runtime test integrity key v1".utf8)
    ))

    static func main() throws {
#if WQPATCH_TESTING
        WQPatchTransaction.setTestJournalIntegrityKey(testIntegrityKey)
#endif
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
        if CommandLine.arguments.count == 4,
           CommandLine.arguments[1] == "--crash-after-first-directory" {
            try crashAfterFirstDirectory(
                containerRoot: URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true),
                backupRoot: URL(fileURLWithPath: CommandLine.arguments[3], isDirectory: true)
            )
            return
        }
        if CommandLine.arguments.count == 4,
           CommandLine.arguments[1] == "--crash-after-applying-journal" {
            try crashAfterApplyingJournal(
                containerRoot: URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true),
                backupRoot: URL(fileURLWithPath: CommandLine.arguments[3], isDirectory: true)
            )
            return
        }
        if CommandLine.arguments.count == 4,
           CommandLine.arguments[1] == "--crash-after-directory-mkdir" {
            try crashAfterDirectoryMkdir(
                containerRoot: URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true),
                backupRoot: URL(fileURLWithPath: CommandLine.arguments[3], isDirectory: true)
            )
            return
        }
        if CommandLine.arguments.count == 5,
           CommandLine.arguments[1] == "--crash-after-first-directory-removal" {
            try crashAfterFirstDirectoryRemoval(
                projectID: UUID(uuidString: CommandLine.arguments[2])!,
                containerRoot: URL(fileURLWithPath: CommandLine.arguments[3], isDirectory: true),
                backupRoot: URL(fileURLWithPath: CommandLine.arguments[4], isDirectory: true)
            )
            return
        }
        if CommandLine.arguments.count == 5,
           CommandLine.arguments[1] == "--crash-after-directory-quarantine" {
            try crashAfterDirectoryQuarantine(
                projectID: UUID(uuidString: CommandLine.arguments[2])!,
                containerRoot: URL(fileURLWithPath: CommandLine.arguments[3], isDirectory: true),
                backupRoot: URL(fileURLWithPath: CommandLine.arguments[4], isDirectory: true)
            )
            return
        }
        try runTest("testPackageRoundTrips", testPackageRoundTrips)
        try runTest("testWorkspaceSeededPatchCreation", testWorkspaceSeededPatchCreation)
        try runTest("testLegacySchemaRoundTrips", testLegacySchemaRoundTrips)
        try runTest("testLegacyProjectFields", testLegacyProjectFields)
        try runTest("testPrivatePackages", testPrivatePackages)
        try runTest("testProtectedPassExtensionPolicy", testProtectedPassExtensionPolicy)
        try runTest("testImportExportAndCorruption", testImportExportAndCorruption)
        try runTest("testWorkspaceSynchronization", testWorkspaceSynchronization)
        try runTest("testPathValidationAndSymlinks", testPathValidationAndSymlinks)
        try runTest("testDuplicateTargets", testDuplicateTargets)
        try runTest("testMultiBundleApplyAndRestore", testMultiBundleApplyAndRestore)
        try runTest("testSchemaTwoJournalRestore", testSchemaTwoJournalRestore)
        try runTest("testSchemaThreeJournalRestore", testSchemaThreeJournalRestore)
        try runTest("testSchemaFourJournalRestore", testSchemaFourJournalRestore)
        try runTest("testLegacyDirectoryJournalRequiresRecovery", testLegacyDirectoryJournalRequiresRecovery)
        try runTest("testMultiBundlePermissionsPreflight", testMultiBundlePermissionsPreflight)
        try runTest("testMultiBundleRollbackAndFingerprintValidation", testMultiBundleRollbackAndFingerprintValidation)
        try runTest("testLegacyJournalRestore", testLegacyJournalRestore)
        try runTest("testConcurrentMultiBundleApply", testConcurrentMultiBundleApply)
        try runTest("testMultiBundleInterruptedApplyRecovery", testMultiBundleInterruptedApplyRecovery)
        try runTest("testApplyTwiceAndRestore", testApplyTwiceAndRestore)
        try runTest("testIndividualRuleTransactions", testIndividualRuleTransactions)
        try runTest("testRuleRestoreAfterWorkspaceFileRemoval", testRuleRestoreAfterWorkspaceFileRemoval)
        try runTest("testIndividualRuleFailuresAndRecovery", testIndividualRuleFailuresAndRecovery)
        try runTest("testConcurrentRuleApply", testConcurrentRuleApply)
        try runTest("testRuleInspectionPrivacyBoundary", testRuleInspectionPrivacyBoundary)
        try runTest("testInstallationStatusInspection", testInstallationStatusInspection)
        try runTest("testValidatedJournalInspection", testValidatedJournalInspection)
        try runTest("testNewDirectoriesAreRemovedOnRestore", testNewDirectoriesAreRemovedOnRestore)
        try runTest("testDirectoriesOnlyApplyRestoreAndInspect", testDirectoriesOnlyApplyRestoreAndInspect)
        try runTest("testDirectoryApplyPreservesPreexistingTargets", testDirectoryApplyPreservesPreexistingTargets)
        try runTest("testDirectoryApplyRecoversAfterInterruption", testDirectoryApplyRecoversAfterInterruption)
        try runTest("testDirectoryApplyRecoversAfterJournalInterruption", testDirectoryApplyRecoversAfterJournalInterruption)
        try runTest("testDirectoryMkdirInterruptionPreservesUnownedDirectory", testDirectoryMkdirInterruptionPreservesUnownedDirectory)
        try runTest("testDirectoryApplyJournalFailureRollsBack", testDirectoryApplyJournalFailureRollsBack)
        try runTest("testDirectoryCreationRacePreservesForeignDirectory", testDirectoryCreationRacePreservesForeignDirectory)
        try runTest("testDirectorySubstitutionPreservesForeignDirectory", testDirectorySubstitutionPreservesForeignDirectory)
        try runTest("testDirectorySymlinkSubstitutionPreservesOutsideContent", testDirectorySymlinkSubstitutionPreservesOutsideContent)
        try runTest("testDirectoryRemovalRacePreservesReplacement", testDirectoryRemovalRacePreservesReplacement)
        try runTest("testDirectoryRestoreRecoversAfterQuarantineInterruption", testDirectoryRestoreRecoversAfterQuarantineInterruption)
        try runTest("testDirectoryRestorePreservesUnexpectedContent", testDirectoryRestorePreservesUnexpectedContent)
        try runTest("testDirectoryRestoreRecoversAfterInterruption", testDirectoryRestoreRecoversAfterInterruption)
        try runTest("testDirectoryTargetsRejectTraversalAndSymlinks", testDirectoryTargetsRejectTraversalAndSymlinks)
        try runTest("testTamperedDirectoryJournalCannotEscapeBundle", testTamperedDirectoryJournalCannotEscapeBundle)
        try runTest("testJournalIntegrityRejectsTampering", testJournalIntegrityRejectsTampering)
        try runTest("testTamperedJournalRollbackPreservesFilesystem", testTamperedJournalRollbackPreservesFilesystem)
        try runTest("testJournalIntegrityUsesKeychainWhenConfigured", testJournalIntegrityUsesKeychainWhenConfigured)
        try runTest("testJournalKeyLossRequiresRecoveryWithoutMutation", testJournalKeyLossRequiresRecoveryWithoutMutation)
        try runTest("testJournalKeyStoreCreationIsConcurrentAndIdempotent", testJournalKeyStoreCreationIsConcurrentAndIdempotent)
        try runTest("testJournalKeyStoreFailuresRemainDistinct", testJournalKeyStoreFailuresRemainDistinct)
        try runTest("testJournalSizeAndStructureLimits", testJournalSizeAndStructureLimits)
        try runTest("testEmptyDirectoryJournalWithoutTargetsRequiresRecovery", testEmptyDirectoryJournalWithoutTargetsRequiresRecovery)
        try runTest("testCrossProjectTargetCollision", testCrossProjectTargetCollision)
        try runTest("testExternalModificationIsRejected", testExternalModificationIsRejected)
        try runTest("testApplyFailureRollsBack", testApplyFailureRollsBack)
        try runTest("testInterruptedApplyRecoversAfterRestart", testInterruptedApplyRecoversAfterRestart)
        try runTest("testRestoreFailurePreservesBackups", testRestoreFailurePreservesBackups)
        print("WQPatch runtime tests: PASS")
    }

    private static func runTest(_ name: String, _ test: () throws -> Void) throws {
        FileHandle.standardError.write(Data("TEST START: \(name)\n".utf8))
        do {
            try test()
            FileHandle.standardError.write(Data("TEST PASS: \(name)\n".utf8))
        } catch {
            FileHandle.standardError.write(
                Data("TEST FAIL: \(name): \(String(reflecting: error))\n".utf8)
            )
            throw error
        }
    }

    private static func diagnosticStep<T>(_ name: String, _ operation: () throws -> T) throws -> T {
        FileHandle.standardError.write(Data("STEP START: \(name)\n".utf8))
        do {
            let result = try operation()
            FileHandle.standardError.write(Data("STEP PASS: \(name)\n".utf8))
            return result
        } catch {
            FileHandle.standardError.write(
                Data("STEP FAIL: \(name): \(String(reflecting: error))\n".utf8)
            )
            throw error
        }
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
                let now = Date()
                let project = WQPatchProject(
                    id: UUID(),
                    name: name,
                    author: "Test Author",
                    isPrivate: isPrivate,
                    createdAt: now,
                    updatedAt: now,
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
                try check(decoded == project, "metadata-only package preserves all selected bundles")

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

            let now = Date()
            let emptyProject = WQPatchProject(
                id: UUID(),
                name: "Empty Draft",
                author: "Test Author",
                isPrivate: false,
                createdAt: now,
                updatedAt: now,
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
        let publicPackage = try diagnosticStep("encode public package") {
            try WQPatchCodec.encode(project: publicProject, password: nil)
        }
        try diagnosticStep("accept public .3105 extension") {
            try WQPatchCodec.validateImportExtension(publicPackage, sourceExtension: "3105")
        }
        try diagnosticStep("reject public package with .3105pass extension") {
            try expectFailure("public package with .3105pass extension is rejected") {
                try WQPatchCodec.validateImportExtension(publicPackage, sourceExtension: "3105pass")
            }
        }
        try diagnosticStep("reject unsupported public package extension") {
            try expectFailure("unsupported package extension is rejected") {
                try WQPatchCodec.validateImportExtension(publicPackage, sourceExtension: "zip")
            }
        }
        try diagnosticStep("inspect public protection status") {
            try check(
                (try WQPatchCodec.inspect(publicPackage)).isPasswordProtected == false,
                "public package remains unprotected"
            )
        }

        let privateProject = makeProject(name: "Private Pass Alias", isPrivate: true, rules: [
            makeRule(path: "Documents/private.bin", replacement: Data("private".utf8))
        ])
        let privatePackage = try diagnosticStep("encode protected package") {
            try WQPatchCodec.encode(project: privateProject, password: "test pass")
        }
        try diagnosticStep("accept protected .3105pass extension") {
            try WQPatchCodec.validateImportExtension(privatePackage, sourceExtension: "3105pass")
        }
        try diagnosticStep("inspect protected package flag") {
            try check(
                (try WQPatchCodec.inspect(privatePackage)).isPasswordProtected,
                "protected 3105PATCH package is accepted for .3105pass"
            )
        }
        try diagnosticStep("accept protected package with .3105 extension") {
            try WQPatchCodec.validateImportExtension(privatePackage, sourceExtension: "3105")
        }

        var truncated = privatePackage
        truncated.removeLast(12)
        try diagnosticStep("reject truncated protected package") {
            try expectFailure("truncated private .3105pass package is rejected") {
                _ = try WQPatchCodec.decode(truncated, password: "test pass")
            }
        }

        var corrupt = privatePackage
        corrupt[corrupt.count - 1] ^= 0x01
        try diagnosticStep("reject corrupted protected package") {
            try expectFailure("corrupted private .3105pass package is rejected") {
                _ = try WQPatchCodec.decode(corrupt, password: "test pass")
            }
        }

        try diagnosticStep("reject wrong protected-package password") {
            try expectFailure("wrong password is rejected") {
                _ = try WQPatchCodec.decode(privatePackage, password: "wrong pass")
            }
        }
        try diagnosticStep("reject unsupported protected-package extension") {
            try expectFailure("unsupported extension is rejected") {
                try WQPatchCodec.validateImportExtension(privatePackage, sourceExtension: "zip")
            }
        }

        try diagnosticStep("temporary package and transaction filesystem sequence") {
            try withTemporaryDirectory { directory in
                FileHandle.standardError.write(
                    Data("TEMP ROOT: \(directory.path)\n".utf8)
                )
                let source = directory.appendingPathComponent("private.3105pass")
                let importedRoot = directory.appendingPathComponent("Imported", isDirectory: true)
                let exported = directory.appendingPathComponent("exported.3105pass")
                try diagnosticStep("write protected package source") {
                    try privatePackage.write(to: source)
                }
                let rejectedRoot = directory.appendingPathComponent("Rejected", isDirectory: true)
                try diagnosticStep("reject import with incorrect password") {
                    try expectFailure("protected import rejects an incorrect password") {
                        _ = try WQPatchPackageStore.importPackage(
                            from: source,
                            password: "wrong pass",
                            into: rejectedRoot
                        )
                    }
                }
                try diagnosticStep("confirm failed import leaves no destination") {
                    try check(
                        !FileManager.default.fileExists(atPath: rejectedRoot.path),
                        "failed protected import leaves no package or Workspace"
                    )
                }
                let imported = try diagnosticStep("import protected package with correct password") {
                    try WQPatchPackageStore.importPackage(
                        from: source,
                        password: "test pass",
                        into: importedRoot
                    )
                }
                try diagnosticStep("verify imported extension") {
                    try check(
                        imported.pathExtension.lowercased() == "3105pass",
                        "protected import is stored with .3105pass"
                    )
                }
                try diagnosticStep("verify private import has no editable Workspace") {
                    try check(
                        try WQPatchWorkspaceStore.workspaceURL(
                            projectID: privateProject.id,
                            in: importedRoot
                        ) == nil,
                        "imported private packages do not expose an editable Workspace"
                    )
                }
                try diagnosticStep("reject duplicate protected import") {
                    try expectFailure("duplicate protected package imports are rejected") {
                        _ = try WQPatchPackageStore.importPackage(
                            from: source,
                            password: "test pass",
                            into: importedRoot
                        )
                    }
                }
                try diagnosticStep("export protected package") {
                    try WQPatchPackageStore.exportPackage(
                        at: imported,
                        password: "test pass",
                        to: exported
                    )
                }
                let exportedData = try diagnosticStep("read exported protected package") {
                    try Data(contentsOf: exported)
                }
                try diagnosticStep("verify exported package protection") {
                    try check(
                        (try WQPatchCodec.inspect(exportedData)).isPasswordProtected,
                        "protected export remains password protected"
                    )
                }
                let exportedProject = try diagnosticStep("decode exported protected package") {
                    try WQPatchCodec.decode(exportedData, password: "test pass")
                }
                try diagnosticStep("compare exported project metadata and content") {
                    try check(
                        exportedProject == privateProject,
                        "an imported private package can be exported again without losing its contents"
                    )
                }

                let container = directory.appendingPathComponent("private-container", isDirectory: true)
                let target = container.appendingPathComponent("Documents/private.bin")
                try diagnosticStep("create apply container and original file") {
                    try FileManager.default.createDirectory(
                        at: target.deletingLastPathComponent(),
                        withIntermediateDirectories: true
                    )
                    try Data("original".utf8).write(to: target)
                }
                let backups = directory.appendingPathComponent("private-backups", isDirectory: true)
                let receipt = try diagnosticStep("apply imported protected project") {
                    try WQPatchTransaction.apply(
                        project: exportedProject,
                        containerRoot: container,
                        backupRoot: backups
                    )
                }
                let appliedJournal = try diagnosticStep("read journal before restore") {
                    try PropertyListDecoder().decode(
                        TestJournal.self,
                        from: Data(contentsOf: receipt.journalURL)
                    )
                }
                let ownedDirectories = (appliedJournal.createdDirectoryIdentities ?? []).map {
                    "\($0.relativePath)=\($0.identity.device):\($0.identity.inode)"
                }.joined(separator: ",")
                let pendingTarget = appliedJournal.pendingDirectoryTarget.map {
                    "\($0.bundleID):\($0.relativePath)"
                } ?? "nil"
                let plannedDirectories = (appliedJournal.directoryPlan ?? []).map { entry in
                    let identity = entry.preexistingIdentity.map {
                        "\($0.device):\($0.inode)"
                    } ?? "created"
                    return "\(entry.bundleID):\(entry.relativePath)=\(identity)"
                }.joined(separator: ",")
                let journalRecords = appliedJournal.records.map { record in
                    "\(record.relativePath):original=\(record.originalExisted):recovery=\(record.recoveryFile ?? "nil")"
                }.joined(separator: ",")
                let journalSnapshot = "JOURNAL SNAPSHOT: file=\(receipt.journalURL.path) "
                    + "schema=\(appliedJournal.schemaVersion) status=\(appliedJournal.status) "
                    + "project=\(appliedJournal.projectID) transaction=\(appliedJournal.transactionID) "
                    + "tagBytes=\(appliedJournal.integrityTag?.count ?? 0) "
                    + "recoveryDirectory=\(appliedJournal.recoveryDirectoryName ?? "nil") "
                    + "pending=\(pendingTarget) plannedDirectories=[\(plannedDirectories)] "
                    + "ownedDirectories=[\(ownedDirectories)] records=[\(journalRecords)] "
                    + "container=\(container.path) backups=\(backups.path)\n"
                FileHandle.standardError.write(
                    Data(journalSnapshot.utf8)
                )
                try diagnosticStep("verify applied replacement bytes") {
                    try check(
                        try Data(contentsOf: target) == Data("private".utf8),
                        "the validated private package applies its replacement content"
                    )
                }
                try diagnosticStep("restore imported protected project") {
                    try WQPatchTransaction.restore(
                        projectID: exportedProject.id,
                        containerRoot: container,
                        backupRoot: backups
                    )
                }
                try diagnosticStep("verify restored original bytes") {
                    try check(
                        try Data(contentsOf: target) == Data("original".utf8),
                        "restoring the private package returns the original file"
                    )
                }
                let publicSource = directory.appendingPathComponent("public.3105pass")
                try diagnosticStep("write public package with protected extension") {
                    try publicPackage.write(to: publicSource)
                }
                try diagnosticStep("reject public package fraudulently named .3105pass") {
                    try expectFailure("normal public package cannot masquerade as protected .3105pass") {
                        _ = try WQPatchPackageStore.importPackage(
                            from: publicSource,
                            password: nil,
                            into: importedRoot
                        )
                    }
                }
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
                    journal.schemaVersion == 5
                        && journal.bundleIdentifiers == bundleIDs
                        && Set(journal.containerFingerprints?.keys.map { $0 } ?? []) == Set(bundleIDs)
                        && journal.records.compactMap(\.bundleID).count == bundleCount,
                    "one authenticated v5 journal records every bundle and fingerprint"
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
            journal.removeValue(forKey: "declaredDirectoryTargets")
            journal.removeValue(forKey: "directoryPlan")
            journal.removeValue(forKey: "createdDirectoryIdentities")
            journal.removeValue(forKey: "integrityTag")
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

    private static func testSchemaThreeJournalRestore() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let target = root.appendingPathComponent("Documents/schema3.bin")
            try FileManager.default.createDirectory(
                at: target.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("schema3-original".utf8).write(to: target)
            let project = makeProject(name: "Schema three journal", rules: [
                makeRule(path: "Documents/schema3.bin", replacement: Data("schema3-patched".utf8))
            ])
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            var journal = try PropertyListSerialization.propertyList(
                from: Data(contentsOf: receipt.journalURL),
                options: [],
                format: nil
            ) as? [String: Any] ?? [:]
            journal["schemaVersion"] = 3
            journal.removeValue(forKey: "declaredDirectoryTargets")
            journal.removeValue(forKey: "directoryPlan")
            journal.removeValue(forKey: "createdDirectoryIdentities")
            journal.removeValue(forKey: "integrityTag")
            let schemaThreeData = try PropertyListSerialization.data(
                fromPropertyList: journal,
                format: .binary,
                options: 0
            )
            try schemaThreeData.write(to: receipt.journalURL, options: .atomic)

            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(
                try Data(contentsOf: target) == Data("schema3-original".utf8),
                "schema-v3 file journal remains restorable"
            )
        }
    }

    private static func testSchemaFourJournalRestore() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let target = root.appendingPathComponent("Documents/schema4.bin")
            try FileManager.default.createDirectory(
                at: target.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("schema4-original".utf8).write(to: target)
            let project = makeProject(name: "Schema four journal", rules: [
                makeRule(path: "Documents/schema4.bin", replacement: Data("schema4-patched".utf8))
            ])
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            var journal = try PropertyListSerialization.propertyList(
                from: Data(contentsOf: receipt.journalURL),
                options: [],
                format: nil
            ) as? [String: Any] ?? [:]
            journal["schemaVersion"] = 4
            journal.removeValue(forKey: "directoryPlan")
            journal.removeValue(forKey: "createdDirectoryIdentities")
            journal.removeValue(forKey: "integrityTag")
            let schemaFourData = try PropertyListSerialization.data(
                fromPropertyList: journal,
                format: .binary,
                options: 0
            )
            try schemaFourData.write(to: receipt.journalURL, options: .atomic)

            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(
                try Data(contentsOf: target) == Data("schema4-original".utf8),
                "schema-v4 file journal remains restorable when it owns no directories"
            )
        }
    }

    private static func testLegacyDirectoryJournalRequiresRecovery() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let project = makeProject(
                name: "Legacy directory journal",
                directories: [makeDirectory("Library/Created")],
                rules: []
            )
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            var journal = try PropertyListSerialization.propertyList(
                from: Data(contentsOf: receipt.journalURL),
                options: [],
                format: nil
            ) as? [String: Any] ?? [:]
            journal["schemaVersion"] = 4
            journal.removeValue(forKey: "directoryPlan")
            journal.removeValue(forKey: "createdDirectoryIdentities")
            journal.removeValue(forKey: "integrityTag")
            let legacyData = try PropertyListSerialization.data(
                fromPropertyList: journal,
                format: .binary,
                options: 0
            )
            try legacyData.write(to: receipt.journalURL, options: .atomic)

            let target = root.appendingPathComponent("Library/Created", isDirectory: true)
            let inspection = try WQPatchTransaction.inspectInstallation(
                project: project,
                containerRoot: root,
                backupRoots: [backups]
            )
            try check(
                inspection["state"] as? String == WQPatchInstallationState.recoveryRequired.rawValue,
                "legacy directory journal is not reported as safely installed"
            )
            let inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "legacy-directories.3105",
                backupRoots: [backups]
            )
            try check(
                inventory.first?["status"] as? String == "recovery_required",
                "legacy directory journal is not exposed as safely restorable"
            )
            try expectFailure("legacy journal cannot authorize directory removal without authenticated ownership") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            try check(
                FileManager.default.fileExists(atPath: target.path),
                "legacy directory remains untouched when ownership cannot be authenticated"
            )
        }

        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let existing = root.appendingPathComponent("Library/Existing", isDirectory: true)
            let keepFile = existing.appendingPathComponent("keep.bin")
            try FileManager.default.createDirectory(at: existing, withIntermediateDirectories: true)
            try Data("keep".utf8).write(to: keepFile)
            let project = makeProject(
                name: "Legacy Preexisting Directory",
                directories: [makeDirectory("Library/Existing")],
                rules: []
            )
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            var journal = try PropertyListSerialization.propertyList(
                from: Data(contentsOf: receipt.journalURL),
                options: [],
                format: nil
            ) as? [String: Any] ?? [:]
            journal["schemaVersion"] = 4
            journal.removeValue(forKey: "directoryPlan")
            journal.removeValue(forKey: "createdDirectoryIdentities")
            journal.removeValue(forKey: "integrityTag")
            let legacyData = try PropertyListSerialization.data(
                fromPropertyList: journal,
                format: .binary,
                options: 0
            )
            try legacyData.write(to: receipt.journalURL, options: .atomic)

            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoot: root,
                backupRoot: backups
            )
            let keepContent = try Data(contentsOf: keepFile)
            try check(
                FileManager.default.fileExists(atPath: existing.path)
                    && keepContent == Data("keep".utf8),
                "legacy journal with no created directories restores without removing preexisting content"
            )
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
            let inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "legacy.3105",
                backupRoots: [backups]
            )
            try check(
                inventory.first?["integrity"] as? String == "valid"
                    && inventory.first?["journalAuthentication"] as? String == "legacy_unverified",
                "legacy journal inventory distinguishes validated contents from unauthenticated ownership"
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

    private static func testDirectoriesOnlyApplyRestoreAndInspect() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let project = makeProject(
                name: "Directories Only",
                directories: [
                    makeDirectory("Library/Created/Nested"),
                    makeDirectory("Documents/Created")
                ],
                rules: []
            )
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            let nested = root.appendingPathComponent("Library/Created/Nested", isDirectory: true)
            let documents = root.appendingPathComponent("Documents/Created", isDirectory: true)
            try check(FileManager.default.fileExists(atPath: nested.path), "apply creates nested directory targets")
            try check(FileManager.default.fileExists(atPath: documents.path), "apply creates multiple directory targets")

            let journal = try PropertyListDecoder().decode(
                TestJournal.self,
                from: Data(contentsOf: receipt.journalURL)
            )
            try check(journal.schemaVersion == 5, "directory target metadata uses the current journal schema")
            try check(
                journal.declaredDirectoryTargets?.count == 2,
                "journal preserves requested directory targets"
            )
            try check(
                journal.createdDirectoryTargets?.count == 5,
                "journal distinguishes all newly created directories from declared targets"
            )
            let installed = try WQPatchTransaction.inspectInstallation(
                project: project,
                containerRoot: root,
                backupRoots: [backups]
            )
            try check(
                installed["state"] as? String == WQPatchInstallationState.installed.rawValue,
                "directory-only transaction is inspected as installed"
            )
            try check(installed["matchedTargets"] as? Int == 2, "directory-only inspection counts directory targets")

            let inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "Directories Only.3105",
                backupRoots: [backups]
            )
            try check(
                inventory.first?["integrity"] as? String == "valid"
                    && inventory.first?["status"] as? String == "applied",
                "directory-only journal is included as a valid backup inventory item"
            )

            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(!FileManager.default.fileExists(atPath: nested.path), "restore removes nested transaction directories")
            try check(!FileManager.default.fileExists(atPath: documents.path), "restore removes other transaction directories")
            let restoredInventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "Directories Only.3105",
                backupRoots: [backups]
            )
            try check(
                restoredInventory.first?["integrity"] as? String == "valid"
                    && restoredInventory.first?["status"] as? String == "restored",
                "restored directory-only journal remains valid and inspectable"
            )
            try expectFailure("repeated directory-only restore has no active transaction") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            let notInstalled = try WQPatchTransaction.inspectInstallation(
                project: project,
                containerRoot: root,
                backupRoots: [backups]
            )
            try check(
                notInstalled["state"] as? String == WQPatchInstallationState.notInstalled.rawValue,
                "restored directory-only project is no longer installed"
            )
        }
    }

    private static func testDirectoryApplyPreservesPreexistingTargets() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let preexisting = root.appendingPathComponent("Library/Existing", isDirectory: true)
            let existingFile = preexisting.appendingPathComponent("keep.bin")
            try FileManager.default.createDirectory(at: preexisting, withIntermediateDirectories: true)
            try Data("keep".utf8).write(to: existingFile)
            let project = makeProject(
                name: "Preexisting Directory",
                directories: [
                    makeDirectory("Library/Existing"),
                    makeDirectory("Library/New/Nested")
                ],
                rules: []
            )
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            let journal = try PropertyListDecoder().decode(
                TestJournal.self,
                from: Data(contentsOf: receipt.journalURL)
            )
            let createdPaths = Set(journal.createdDirectoryTargets?.map(\.relativePath) ?? [])
            try check(!createdPaths.contains("Library/Existing"), "preexisting destination is not recorded as created")
            try check(createdPaths.contains("Library/New/Nested"), "new destination is recorded as created")

            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(FileManager.default.fileExists(atPath: preexisting.path), "restore preserves preexisting directory")
            try check(try Data(contentsOf: existingFile) == Data("keep".utf8), "restore preserves preexisting contents")
            try check(
                !FileManager.default.fileExists(atPath: root.appendingPathComponent("Library/New").path),
                "restore removes only newly created nested directories"
            )
        }
    }

    private static func testDirectoryApplyRecoversAfterInterruption() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let projectID = UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!
            let first = root.appendingPathComponent("Alpha", isDirectory: true)
            let second = root.appendingPathComponent("Beta", isDirectory: true)
            let child = Process()
            child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
            child.arguments = ["--crash-after-first-directory", root.path, backups.path]
            try child.run()
            child.waitUntilExit()
            try check(
                child.terminationReason == .exit && child.terminationStatus == 88,
                "child process stopped after creating the first directory"
            )
            try check(FileManager.default.fileExists(atPath: first.path), "interrupted apply left its first directory")
            try check(!FileManager.default.fileExists(atPath: second.path), "interrupted apply did not create later directories")

            try WQPatchTransaction.restore(
                projectID: projectID,
                containerRoot: root,
                backupRoot: backups
            )
            try check(!FileManager.default.fileExists(atPath: first.path), "recovery removes directory created before interruption")
            try check(!FileManager.default.fileExists(atPath: second.path), "recovery leaves uncreated directory absent")
        }
    }

    private static func testDirectoryApplyRecoversAfterJournalInterruption() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let projectID = UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!
            let child = Process()
            child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
            child.arguments = ["--crash-after-applying-journal", root.path, backups.path]
            try child.run()
            child.waitUntilExit()
            try check(
                child.terminationReason == .exit && child.terminationStatus == 90,
                "child process stopped after the applying journal was atomically persisted"
            )
            try check(
                !FileManager.default.fileExists(atPath: root.appendingPathComponent("Alpha").path),
                "journal interruption happened before directory mutation"
            )

            try WQPatchTransaction.restore(
                projectID: projectID,
                containerRoot: root,
                backupRoot: backups
            )
            try check(
                !FileManager.default.fileExists(atPath: root.appendingPathComponent("Alpha").path)
                    && !FileManager.default.fileExists(atPath: root.appendingPathComponent("Beta").path),
                "recovery accepts the complete atomic journal and leaves untouched directories absent"
            )
        }
    }

    private static func testDirectoryMkdirInterruptionPreservesUnownedDirectory() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let child = Process()
            child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
            child.arguments = ["--crash-after-directory-mkdir", root.path, backups.path]
            try child.run()
            child.waitUntilExit()
            let ambiguous = root.appendingPathComponent("Library", isDirectory: true)
            try check(
                child.terminationReason == .exit && child.terminationStatus == 91,
                "child stopped after mkdirat and before persisting directory identity"
            )
            try check(FileManager.default.fileExists(atPath: ambiguous.path), "mkdir completed before interruption")
            try expectFailure("restore cannot infer ownership from a pending path") {
                try WQPatchTransaction.restore(
                    projectID: UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            try check(
                FileManager.default.fileExists(atPath: ambiguous.path),
                "recovery preserves a directory whose ownership was not journaled"
            )
            try expectFailure("repeated restore cannot infer pending directory ownership") {
                try WQPatchTransaction.restore(
                    projectID: UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            try check(
                FileManager.default.fileExists(atPath: ambiguous.path),
                "repeated recovery preserves the unowned directory"
            )
            let inventory = try WQPatchTransaction.backupInventory(
                projectID: UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!,
                projectName: "Interrupted mkdir",
                packagePath: "interrupted.3105",
                backupRoots: [backups]
            )
            try check(
                inventory.first?["status"] as? String == "recovery_required",
                "inventory marks an authenticated pending directory operation for recovery"
            )
        }
    }

    private static func testDirectoryApplyJournalFailureRollsBack() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let project = makeProject(
                name: "Journal Commit Failure",
                directories: [makeDirectory("Library/Created")],
                rules: []
            )
            try expectFailure("failure before applied journal persistence propagates") {
                _ = try WQPatchTransaction.apply(
                    project: project,
                    containerRoot: root,
                    backupRoot: backups,
                    beforeJournalWrite: { if $0 == "applied" { throw TestFailure.injected } }
                )
            }
            try check(
                !FileManager.default.fileExists(atPath: root.appendingPathComponent("Library").path),
                "journal commit failure rolls back created directories"
            )
            let inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "Journal Commit Failure.3105",
                backupRoots: [backups]
            )
            try check(
                inventory.first?["integrity"] as? String == "valid"
                    && inventory.first?["status"] as? String == "rolledBack",
                "failed directory-only apply retains a valid rolled-back journal"
            )
        }
    }

    private static func testDirectoryCreationRacePreservesForeignDirectory() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let project = makeProject(
                name: "Directory Creation Race",
                directories: [makeDirectory("Library/Created")],
                rules: []
            )
            let racedParent = root.appendingPathComponent("Library", isDirectory: true)
            let racedTarget = racedParent.appendingPathComponent("Created", isDirectory: true)
            let foreignFile = racedParent.appendingPathComponent("foreign.bin")
            try expectFailure("a directory created after the preflight is not attributed to the transaction") {
                _ = try WQPatchTransaction.apply(
                    project: project,
                    containerRoot: root,
                    backupRoot: backups,
                    beforeJournalWrite: { phase in
                        guard phase == "applying" else { return }
                        try FileManager.default.createDirectory(
                            at: racedTarget,
                            withIntermediateDirectories: true
                        )
                        try Data("foreign".utf8).write(to: foreignFile)
                    }
                )
            }
            try check(
                try Data(contentsOf: foreignFile) == Data("foreign".utf8),
                "foreign data created during preflight remains untouched"
            )
            try expectFailure("recovery refuses to remove a raced directory") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            try check(
                FileManager.default.fileExists(atPath: racedTarget.path)
                    && FileManager.default.fileExists(atPath: foreignFile.path),
                "failed recovery preserves the raced target and its contents"
            )
        }

        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let parent = root.appendingPathComponent("Library", isDirectory: true)
            let target = parent.appendingPathComponent("Created", isDirectory: true)
            let foreignFile = target.appendingPathComponent("foreign.bin")
            try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
            let project = makeProject(
                name: "Directory EEXIST Race",
                directories: [makeDirectory("Library/Created")],
                rules: []
            )
            try expectFailure("mkdirat EEXIST does not claim another process's directory") {
                _ = try WQPatchTransaction.apply(
                    project: project,
                    containerRoot: root,
                    backupRoot: backups,
                    beforeDirectoryCreate: { index in
                        guard index == 1 else { return }
                        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: false)
                        try Data("raced".utf8).write(to: foreignFile)
                    }
                )
            }
            try check(
                try Data(contentsOf: foreignFile) == Data("raced".utf8),
                "directory appearing between identity check and mkdirat is preserved"
            )
        }
    }

    private static func testDirectorySubstitutionPreservesForeignDirectory() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let originalCreated = root.appendingPathComponent("Library", isDirectory: true)
            let displaced = root.appendingPathComponent("Displaced", isDirectory: true)
            let replacement = root.appendingPathComponent("Library", isDirectory: true)
            let foreignFile = replacement.appendingPathComponent("foreign.bin")
            let project = makeProject(
                name: "Directory Identity Substitution",
                directories: [makeDirectory("Library/Created/Nested")],
                rules: []
            )
            try expectFailure("replacing a created directory changes its ownership identity") {
                _ = try WQPatchTransaction.apply(
                    project: project,
                    containerRoot: root,
                    backupRoot: backups,
                    afterDirectoryCreate: { index in
                        guard index == 0 else { return }
                        try FileManager.default.moveItem(at: originalCreated, to: displaced)
                        try FileManager.default.createDirectory(at: replacement, withIntermediateDirectories: false)
                        try Data("foreign".utf8).write(to: foreignFile)
                    }
                )
            }
            let replacementContents = try Data(contentsOf: foreignFile)
            try check(
                FileManager.default.fileExists(atPath: displaced.path)
                    && FileManager.default.fileExists(atPath: foreignFile.path)
                    && replacementContents == Data("foreign".utf8),
                "rollback preserves both displaced and substituted directories"
            )
        }
    }

    private static func testDirectorySymlinkSubstitutionPreservesOutsideContent() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let outside = directory.appendingPathComponent("outside", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: false)
            let outsideFile = outside.appendingPathComponent("keep.bin")
            try Data("outside".utf8).write(to: outsideFile)
            let created = root.appendingPathComponent("Library", isDirectory: true)
            let displaced = root.appendingPathComponent("Displaced", isDirectory: true)
            let link = root.appendingPathComponent("Library", isDirectory: true)
            let project = makeProject(
                name: "Directory Symlink Substitution",
                directories: [makeDirectory("Library/Created/Nested")],
                rules: []
            )
            try expectFailure("a created directory replaced by a symlink is rejected") {
                _ = try WQPatchTransaction.apply(
                    project: project,
                    containerRoot: root,
                    backupRoot: backups,
                    afterDirectoryCreate: { index in
                        guard index == 0 else { return }
                        try FileManager.default.moveItem(at: created, to: displaced)
                        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: outside)
                    }
                )
            }
            let outsideContents = try Data(contentsOf: outsideFile)
            try check(
                FileManager.default.fileExists(atPath: displaced.path)
                    && FileManager.default.fileExists(atPath: link.path)
                    && outsideContents == Data("outside".utf8),
                "symlink substitution preserves the outside destination and displaced directory"
            )
            try expectFailure("recovery does not follow or remove the substituted symlink") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            try check(
                FileManager.default.fileExists(atPath: outsideFile.path),
                "recovery leaves outside content unchanged"
            )
        }
    }

    private static func testDirectoryRemovalRacePreservesReplacement() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let project = makeProject(
                name: "Directory Removal Race",
                directories: [makeDirectory("Library/Created")],
                rules: []
            )
            _ = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            let parent = root.appendingPathComponent("Library", isDirectory: true)
            let target = parent.appendingPathComponent("Created", isDirectory: true)
            let displaced = parent.appendingPathComponent("Created-displaced", isDirectory: true)
            let foreignFile = target.appendingPathComponent("foreign.bin")
            try expectFailure("a replacement inserted at the removal boundary is not deleted") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoot: root,
                    backupRoot: backups,
                    beforeDirectoryRemoval: { index in
                        guard index == 0 else { return }
                        try FileManager.default.moveItem(at: target, to: displaced)
                        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: false)
                        try Data("foreign".utf8).write(to: foreignFile)
                    }
                )
            }
            let contents = try Data(contentsOf: foreignFile)
            try check(
                FileManager.default.fileExists(atPath: displaced.path)
                    && FileManager.default.fileExists(atPath: target.path)
                    && contents == Data("foreign".utf8),
                "atomic quarantine preserves both the displaced directory and raced replacement"
            )
        }
    }

    private static func testDirectoryRestoreRecoversAfterQuarantineInterruption() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let projectID = UUID()
            let project = makeProject(
                id: projectID,
                name: "Quarantine Interruption",
                directories: [makeDirectory("Library/Created")],
                rules: []
            )
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            let child = Process()
            child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
            child.arguments = [
                "--crash-after-directory-quarantine",
                projectID.uuidString,
                root.path,
                backups.path
            ]
            try child.run()
            child.waitUntilExit()
            try check(
                child.terminationReason == .exit && child.terminationStatus == 91,
                "child stopped after atomically moving a directory into its recovery quarantine"
            )
            let journal = try PropertyListDecoder().decode(
                TestJournal.self,
                from: Data(contentsOf: receipt.journalURL)
            )
            guard let createdDirectory = journal.createdDirectoryIdentities?.first(where: {
                $0.relativePath == "Library/Created"
            }) else {
                throw TestFailure.assertion("interrupted restore retains the created directory identity")
            }
            let quarantineName = ".wqpatch-remove-\(createdDirectory.identity.device)-\(createdDirectory.identity.inode)"
            try check(
                !FileManager.default.fileExists(
                    atPath: root.appendingPathComponent("Library/Created").path
                )
                    && FileManager.default.fileExists(
                        atPath: root.appendingPathComponent("Library/\(quarantineName)").path
                    ),
                "crash leaves the owned directory at its authenticated quarantine path"
            )

            try WQPatchTransaction.restore(
                projectID: projectID,
                containerRoot: root,
                backupRoot: backups
            )
            try check(
                !FileManager.default.fileExists(atPath: root.appendingPathComponent("Library").path),
                "recovery removes the authenticated empty quarantine and completes restore"
            )
        }
    }

    private static func testDirectoryRestorePreservesUnexpectedContent() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let project = makeProject(
                name: "Unexpected Directory Content",
                directories: [makeDirectory("Library/Created/Nested")],
                rules: []
            )
            _ = try WQPatchTransaction.apply(project: project, containerRoot: root, backupRoot: backups)
            let target = root.appendingPathComponent("Library/Created/Nested", isDirectory: true)
            let foreignFile = target.appendingPathComponent("foreign.bin")
            try Data("keep".utf8).write(to: foreignFile)

            do {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoot: root,
                    backupRoot: backups
                )
                throw TestFailure.assertion("restore should reject unexpected directory contents")
            } catch WQPatchError.recoveryRequired {
                // The destination is preserved and the journal remains recoverable.
            }
            try check(FileManager.default.fileExists(atPath: foreignFile.path), "unexpected file is preserved")
            let state = try WQPatchTransaction.inspectInstallation(
                project: project,
                containerRoot: root,
                backupRoots: [backups]
            )
            try check(
                state["state"] as? String == WQPatchInstallationState.recoveryRequired.rawValue,
                "blocked restore is reported as requiring recovery"
            )

            try FileManager.default.removeItem(at: foreignFile)
            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(!FileManager.default.fileExists(atPath: target.path), "restore succeeds after unexpected content is removed")
        }
    }

    private static func testDirectoryRestoreRecoversAfterInterruption() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let projectID = UUID(uuidString: "C29C08F0-61D7-49B6-9D30-8DF4435CEDE8")!
            let project = makeProject(
                id: projectID,
                name: "Interrupted Directory Restore",
                directories: [
                    makeDirectory("Alpha/Created"),
                    makeDirectory("Beta/Created")
                ],
                rules: []
            )
            _ = try WQPatchTransaction.apply(project: project, containerRoot: root, backupRoot: backups)
            let child = Process()
            child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
            child.arguments = [
                "--crash-after-first-directory-removal",
                projectID.uuidString,
                root.path,
                backups.path
            ]
            try child.run()
            child.waitUntilExit()
            try check(
                child.terminationReason == .exit && child.terminationStatus == 89,
                "child process stopped after removing a directory"
            )

            try WQPatchTransaction.restore(
                projectID: projectID,
                containerRoot: root,
                backupRoot: backups
            )
            try check(
                !FileManager.default.fileExists(atPath: root.appendingPathComponent("Alpha").path)
                    && !FileManager.default.fileExists(atPath: root.appendingPathComponent("Beta").path),
                "retry recovers and completes an interrupted directory restore"
            )
        }
    }

    private static func testEmptyDirectoryJournalWithoutTargetsRequiresRecovery() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let project = makeProject(
                name: "Invalid Empty Directory Journal",
                directories: [makeDirectory("Library/Created")],
                rules: []
            )
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            var journal = try PropertyListDecoder().decode(
                TestJournal.self,
                from: Data(contentsOf: receipt.journalURL)
            )
            journal.records = []
            journal.createdDirectoryTargets = []
            journal.declaredDirectoryTargets = []
            try resignJournal(&journal)
            try writeTestJournal(journal, to: receipt.journalURL)

            let status = try WQPatchTransaction.inspectInstallation(
                project: project,
                containerRoot: root,
                backupRoots: [backups]
            )
            try check(
                status["state"] as? String == WQPatchInstallationState.recoveryRequired.rawValue,
                "empty journal without directory targets is not treated as an applied transaction"
            )
            try check(
                FileManager.default.fileExists(atPath: root.appendingPathComponent("Library/Created").path),
                "invalid journal inspection preserves destination evidence"
            )
        }
    }

    private static func testDirectoryTargetsRejectTraversalAndSymlinks() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let outside = directory.appendingPathComponent("outside", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: false)
            let traversalProject = makeProject(
                name: "Directory Traversal",
                directories: [makeDirectory("../outside/escaped")],
                rules: []
            )
            try expectFailure("directory traversal is rejected before destination mutation") {
                _ = try WQPatchTransaction.apply(
                    project: traversalProject,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            try check(
                !FileManager.default.fileExists(atPath: outside.appendingPathComponent("escaped").path),
                "traversal does not create an outside directory"
            )
            try check(
                !FileManager.default.fileExists(atPath: backups.path),
                "invalid directory paths are rejected before creating backup storage"
            )

            let symlinkRoot = directory.appendingPathComponent("symlink-container", isDirectory: true)
            let symlinkOutside = directory.appendingPathComponent("symlink-outside", isDirectory: true)
            let symlinkBackups = directory.appendingPathComponent("symlink-backups", isDirectory: true)
            try FileManager.default.createDirectory(at: symlinkRoot, withIntermediateDirectories: false)
            try FileManager.default.createDirectory(at: symlinkOutside, withIntermediateDirectories: false)
            try FileManager.default.createSymbolicLink(
                at: symlinkRoot.appendingPathComponent("Library"),
                withDestinationURL: symlinkOutside
            )
            let symlinkProject = makeProject(
                name: "Directory Symlink",
                directories: [makeDirectory("Library/Escaped")],
                rules: []
            )
            try expectFailure("directory target cannot traverse a symlink") {
                _ = try WQPatchTransaction.apply(
                    project: symlinkProject,
                    containerRoot: symlinkRoot,
                    backupRoot: symlinkBackups
                )
            }
            try check(
                !FileManager.default.fileExists(atPath: symlinkOutside.appendingPathComponent("Escaped").path),
                "directory symlink does not create content outside the authorized bundle"
            )
        }
    }

    private static func testTamperedDirectoryJournalCannotEscapeBundle() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let outside = directory.appendingPathComponent("outside", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: false)
            let project = makeProject(
                name: "Tampered Directory Journal",
                directories: [makeDirectory("Library/Created")],
                rules: []
            )
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            var journal = try PropertyListDecoder().decode(
                TestJournal.self,
                from: Data(contentsOf: receipt.journalURL)
            )
            let escaped = TestJournalTarget(bundleID: bundleID, relativePath: "../outside/escaped")
            journal.declaredDirectoryTargets = [escaped]
            journal.createdDirectoryTargets = [escaped]
            try resignJournal(&journal)
            try writeTestJournal(journal, to: receipt.journalURL)

            try expectFailure("restore revalidates journal directory paths") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            try check(
                !FileManager.default.fileExists(atPath: outside.appendingPathComponent("escaped").path),
                "tampered journal cannot escape the validated bundle root"
            )
            try check(
                FileManager.default.fileExists(atPath: root.appendingPathComponent("Library/Created").path),
                "tampered journal does not delete the original transaction directory"
            )
        }
    }

    private static func testJournalIntegrityRejectsTampering() throws {
        let mutations: [(String, (inout TestJournal) -> Void)] = [
            ("added declared target", { journal in
                journal.declaredDirectoryTargets?.append(
                    TestJournalTarget(bundleID: bundleID, relativePath: "Library/Added")
                )
            }),
            ("removed declared target", { journal in
                journal.declaredDirectoryTargets = []
            }),
            ("replaced declared target", { journal in
                journal.declaredDirectoryTargets = [
                    TestJournalTarget(bundleID: bundleID, relativePath: "Library/Other")
                ]
            }),
            ("jointly replaced declared and created targets", { journal in
                let replacement = TestJournalTarget(bundleID: bundleID, relativePath: "Library/Other")
                journal.declaredDirectoryTargets = [replacement]
                journal.createdDirectoryTargets = [replacement]
            }),
            ("changed transaction identity", { journal in
                journal.transactionID = UUID()
            }),
            ("changed bundle identity", { journal in
                journal.bundleID = "com.example.attacker"
                journal.bundleIdentifiers = ["com.example.attacker"]
            }),
            ("changed integrity tag", { journal in
                guard var tag = journal.integrityTag, !tag.isEmpty else { return }
                tag[0] ^= 0x01
                journal.integrityTag = tag
            })
        ]

        for (name, mutate) in mutations {
            try withTemporaryDirectory { directory in
                let root = directory.appendingPathComponent("container", isDirectory: true)
                let backups = directory.appendingPathComponent("backups", isDirectory: true)
                try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
                let project = makeProject(
                    name: "Integrity \(name)",
                    directories: [makeDirectory("Library/Created")],
                    rules: []
                )
                let receipt = try WQPatchTransaction.apply(
                    project: project,
                    containerRoot: root,
                    backupRoot: backups
                )
                var journal = try PropertyListDecoder().decode(
                    TestJournal.self,
                    from: Data(contentsOf: receipt.journalURL)
                )
                let before = try Data(contentsOf: receipt.journalURL)
                mutate(&journal)
                try writeTestJournal(journal, to: receipt.journalURL)
                let tamperedJournal = try Data(contentsOf: receipt.journalURL)

                try expectFailure("restore rejects journal with \(name)") {
                    try WQPatchTransaction.restore(
                        projectID: project.id,
                        containerRoot: root,
                        backupRoot: backups
                    )
                }
                let inventory = try WQPatchTransaction.backupInventory(
                    projectID: project.id,
                    projectName: project.name,
                    packagePath: "integrity.3105",
                    backupRoots: [backups]
                )
                try check(
                    inventory.first?["integrity"] as? String == "invalid",
                    "tampered \(name) is reported as invalid in backup inventory"
                )
                let journalAfterRejectedRestore = try Data(contentsOf: receipt.journalURL)
                try check(
                    tamperedJournal != before
                        && journalAfterRejectedRestore == tamperedJournal,
                    "restore leaves the tampered \(name) journal unchanged"
                )
                try check(
                    FileManager.default.fileExists(
                        atPath: root.appendingPathComponent("Library/Created").path
                    ),
                    "tampered \(name) cannot remove transaction directories"
                )
            }
        }
    }

    private static func testTamperedJournalRollbackPreservesFilesystem() throws {
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let projectID = UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!
            let created = root.appendingPathComponent("Alpha", isDirectory: true)
            let child = Process()
            child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
            child.arguments = ["--crash-after-first-directory", root.path, backups.path]
            try child.run()
            child.waitUntilExit()
            try check(
                child.terminationReason == .exit && child.terminationStatus == 88,
                "child stopped after the directory and its ownership journal were persisted"
            )
            try check(FileManager.default.fileExists(atPath: created.path), "partial apply created its first directory")

            let projectBackupRoot = backups.appendingPathComponent(
                projectID.uuidString,
                isDirectory: true
            )
            let transactions = try FileManager.default.contentsOfDirectory(
                at: projectBackupRoot,
                includingPropertiesForKeys: nil
            )
            try check(transactions.count == 1, "interrupted apply created one transaction directory")
            let journalURL = transactions[0].appendingPathComponent("journal.plist")
            var journal = try PropertyListDecoder().decode(
                TestJournal.self,
                from: Data(contentsOf: journalURL)
            )
            if var tag = journal.integrityTag, !tag.isEmpty {
                tag[0] ^= 0x01
                journal.integrityTag = tag
            }
            try writeTestJournal(journal, to: journalURL)
            let tamperedJournal = try Data(contentsOf: journalURL)

            try expectFailure("recovery refuses a partial apply with an invalid journal authenticator") {
                try WQPatchTransaction.restore(
                    projectID: projectID,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            let journalAfterRejectedRestore = try Data(contentsOf: journalURL)
            try check(
                FileManager.default.fileExists(atPath: created.path)
                    && journalAfterRejectedRestore == tamperedJournal,
                "failed authenticated rollback preserves the directory and journal"
            )
            try check(
                !FileManager.default.fileExists(atPath: root.appendingPathComponent("Beta").path),
                "failed authenticated rollback does not create later directories"
            )
        }
    }

    private static func testJournalIntegrityUsesKeychainWhenConfigured() throws {
#if WQPATCH_TESTING
        WQPatchTransaction.setTestJournalIntegrityKey(nil)
        let keyStore = TestJournalKeyStore()
        WQPatchTransaction.setTestJournalKeyStore(keyStore)
        defer {
            WQPatchTransaction.setTestJournalIntegrityKey(testIntegrityKey)
            WQPatchTransaction.setTestJournalKeyStore(nil)
        }
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let target = root.appendingPathComponent("Documents/keychain.bin")
            try FileManager.default.createDirectory(
                at: target.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("original".utf8).write(to: target)
            let project = makeProject(name: "Keychain Integrity", rules: [
                makeRule(path: "Documents/keychain.bin", replacement: Data("patched".utf8))
            ])
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            let journal = try PropertyListDecoder().decode(
                TestJournal.self,
                from: Data(contentsOf: receipt.journalURL)
            )
            try check(
                journal.integrityTag?.count == 32,
                "runtime journal receives a SHA-256 authentication tag from Keychain-backed key storage"
            )
            try check(
                keyStore.counts.creates == 1,
                "Apply creates the integrity key when it is genuinely absent"
            )
            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoot: root,
                backupRoot: backups
            )
            try check(
                try Data(contentsOf: target) == Data("original".utf8),
                "Keychain-backed journal validates for restore"
            )
        }
#endif
    }

    private static func testJournalKeyLossRequiresRecoveryWithoutMutation() throws {
#if WQPATCH_TESTING
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            let target = root.appendingPathComponent("Documents/key-loss.bin")
            try FileManager.default.createDirectory(
                at: target.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try Data("original".utf8).write(to: target)
            let project = makeProject(name: "Lost Key", rules: [
                makeRule(path: "Documents/key-loss.bin", replacement: Data("patched".utf8))
            ])
            let keyStore = TestJournalKeyStore(key: testIntegrityKey)
            WQPatchTransaction.setTestJournalKeyStore(keyStore)
            WQPatchTransaction.setTestJournalIntegrityKey(nil)
            defer {
                WQPatchTransaction.setTestJournalKeyStore(nil)
                WQPatchTransaction.setTestJournalIntegrityKey(testIntegrityKey)
            }
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            let backupBefore = try Data(contentsOf: receipt.journalURL)
            keyStore.setKeyForTesting(nil)
            let countsBeforeRead = keyStore.counts
            try expectFailure("active receipt propagates a missing-key error") {
                _ = try WQPatchTransaction.activeReceipt(
                    projectID: project.id,
                    backupRoot: backups
                )
            }
            try expectFailure("missing journal key is not recreated during restore") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            let inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "lost-key.3105",
                backupRoots: [backups]
            )
            let countsAfterReads = keyStore.counts
            try check(
                inventory.first?["status"] as? String == "recovery_required"
                    && (inventory.first?["error"] as? String)?.contains("missing") == true,
                "inventory distinguishes missing Keychain key as recovery required"
            )
            try check(
                countsAfterReads.creates == countsBeforeRead.creates,
                "journal validation never creates a replacement key"
            )
            try check(
                try Data(contentsOf: receipt.journalURL) == backupBefore,
                "missing key does not modify the journal or backups"
            )
            try check(
                try Data(contentsOf: target) == Data("patched".utf8),
                "missing key does not restore or mutate the patched target"
            )
            keyStore.setKeyForTesting(Data(repeating: 0xa5, count: 32))
            let wrongKeyInventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "wrong-key.3105",
                backupRoots: [backups]
            )
            try check(
                wrongKeyInventory.first?["status"] as? String == "recovery_required"
                    && (wrongKeyInventory.first?["error"] as? String)?.contains("corrupt") == true,
                "wrong journal key is reported as an integrity failure, not a missing key"
            )
            try expectFailure("wrong key cannot authorize restore") {
                try WQPatchTransaction.restore(
                    projectID: project.id,
                    containerRoot: root,
                    backupRoot: backups
                )
            }
            let targetAfterWrongKey = try Data(contentsOf: target)
            let journalAfterWrongKey = try Data(contentsOf: receipt.journalURL)
            try check(
                targetAfterWrongKey == Data("patched".utf8)
                    && journalAfterWrongKey == backupBefore,
                "wrong key cannot mutate the target or journal"
            )
        }
#endif
    }

    private static func testJournalKeyStoreCreationIsConcurrentAndIdempotent() throws {
        let keyStore = TestJournalKeyStore()
        let results = TestDataCollector()
        DispatchQueue.concurrentPerform(iterations: 8) { _ in
            do {
                results.append(try keyStore.createKeyIfAbsent())
            } catch {
                results.append(Data())
            }
        }
        let returnedKeys = results.values
        try check(
            returnedKeys.count == 8
                && returnedKeys.allSatisfy { $0 == Data(repeating: 0x5a, count: 32) },
            "concurrent create-if-absent operations return one existing key"
        )
        try check(
            keyStore.counts.creates == 8,
            "concurrent key creation is exercised without replacing the stored key"
        )
    }

    private static func testJournalKeyStoreFailuresRemainDistinct() throws {
#if WQPATCH_TESTING
        defer {
            WQPatchTransaction.setTestJournalKeyStore(nil)
            WQPatchTransaction.setTestJournalIntegrityKey(testIntegrityKey)
        }
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let project = makeProject(name: "Key Store Failure", rules: [
                makeRule(path: "Documents/key-store.bin", replacement: Data("patched".utf8))
            ])
            let deniedStore = TestJournalKeyStore(key: testIntegrityKey)
            WQPatchTransaction.setTestJournalKeyStore(deniedStore)
            WQPatchTransaction.setTestJournalIntegrityKey(nil)
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            let journalBeforeError = try Data(contentsOf: receipt.journalURL)
            deniedStore.setReadError(WQPatchError.journalKeyAccessDenied)
            let deniedInventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "key-store-error.3105",
                backupRoots: [backups]
            )
            try check(
                deniedInventory.first?["status"] as? String == "recovery_required"
                    && (deniedInventory.first?["error"] as? String)?.contains("access") == true,
                "access denied is distinguished from a missing key"
            )
            let journalAfterError = try Data(contentsOf: receipt.journalURL)
            try check(
                journalAfterError == journalBeforeError,
                "Keychain read failure does not alter the journal"
            )
            deniedStore.setReadError(nil)

            let writeErrorStore = TestJournalKeyStore()
            writeErrorStore.setCreateError(WQPatchError.journalKeychainFailure(-777))
            WQPatchTransaction.setTestJournalKeyStore(writeErrorStore)
            let otherProject = makeProject(name: "Key Creation Failure", rules: [
                makeRule(path: "Documents/other.bin", replacement: Data("patched".utf8))
            ])
            try expectFailure("Keychain write failure is propagated") {
                _ = try WQPatchTransaction.apply(
                    project: otherProject,
                    containerRoot: root,
                    backupRoot: directory.appendingPathComponent("other-backups", isDirectory: true)
                )
            }
            try check(
                writeErrorStore.counts.creates == 1,
                "failed key creation is not hidden or retried as a successful Apply"
            )
        }
#endif
    }

    private static func testJournalSizeAndStructureLimits() throws {
#if WQPATCH_TESTING
        try withTemporaryDirectory { directory in
            let root = directory.appendingPathComponent("container", isDirectory: true)
            let backups = directory.appendingPathComponent("backups", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let project = makeProject(name: "Journal Limits", rules: [
                makeRule(path: "Documents/limits.bin", replacement: Data("patched".utf8))
            ])
            let receipt = try WQPatchTransaction.apply(
                project: project,
                containerRoot: root,
                backupRoot: backups
            )
            let originalData = try Data(contentsOf: receipt.journalURL)
            var journal = try PropertyListDecoder().decode(TestJournal.self, from: originalData)
            let validInventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "valid-limit.3105",
                backupRoots: [backups]
            )
            try check(
                originalData.count <= 32 * 1_024 * 1_024
                    && validInventory.first?["integrity"] as? String == "valid",
                "valid authenticated journal inside the size bound remains readable"
            )

            try Data(repeating: 0x41, count: 32 * 1_024 * 1_024 + 1)
                .write(to: receipt.journalURL, options: .atomic)
            var inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "limits.3105",
                backupRoots: [backups]
            )
            try check(
                (inventory.first?["error"] as? String)?.contains("size limit") == true,
                "oversized journal is rejected before deserialization"
            )

            try Data("bplist00".utf8).write(to: receipt.journalURL, options: .atomic)
            inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "truncated.3105",
                backupRoots: [backups]
            )
            try check(
                (inventory.first?["error"] as? String)?.contains("corrupt") == true,
                "truncated journal is classified as corrupt"
            )

            var excessiveObjects = [UInt8](originalData)
            let objectCountOffset = excessiveObjects.count - 24
            let excessiveObjectCount: UInt64 = 1_000_001
            for byteIndex in 0..<8 {
                let shift = UInt64((7 - byteIndex) * 8)
                excessiveObjects[objectCountOffset + byteIndex] =
                    UInt8((excessiveObjectCount >> shift) & 0xff)
            }
            try Data(excessiveObjects).write(to: receipt.journalURL, options: .atomic)
            inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "object-count.3105",
                backupRoots: [backups]
            )
            try check(
                (inventory.first?["error"] as? String)?.contains("too many or inconsistent") == true,
                "excessive binary-plist object count is rejected by the bounded preflight"
            )

            journal.createdDirectories = Array(repeating: "x", count: 65_537)
            try resignJournal(&journal)
            try writeTestJournal(journal, to: receipt.journalURL)
            inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: "entry-count.3105",
                backupRoots: [backups]
            )
            try check(
                (inventory.first?["error"] as? String)?.contains("too many or inconsistent") == true,
                "decoded journal entry counts are bounded before journal use"
            )
        }
#endif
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

    private static func crashAfterFirstDirectory(
        containerRoot: URL,
        backupRoot: URL
    ) throws {
        let projectID = UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!
        let project = makeProject(
            id: projectID,
            name: "Interrupted Directory Apply",
            directories: [
                makeDirectory("Alpha/Created"),
                makeDirectory("Beta/Created")
            ],
            rules: []
        )
        _ = try WQPatchTransaction.apply(
            project: project,
            containerRoot: containerRoot,
            backupRoot: backupRoot,
            afterDirectoryCreate: { if $0 == 0 { Darwin._exit(88) } }
        )
        throw TestFailure.assertion("child process unexpectedly completed directory apply")
    }

    private static func crashAfterApplyingJournal(
        containerRoot: URL,
        backupRoot: URL
    ) throws {
        let projectID = UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!
        let project = makeProject(
            id: projectID,
            name: "Interrupted Journal Persistence",
            directories: [
                makeDirectory("Alpha/Created"),
                makeDirectory("Beta/Created")
            ],
            rules: []
        )
        _ = try WQPatchTransaction.apply(
            project: project,
            containerRoot: containerRoot,
            backupRoot: backupRoot,
            afterJournalWrite: { if $0 == "applying" { Darwin._exit(90) } }
        )
        throw TestFailure.assertion("child process unexpectedly completed journal interruption")
    }

    private static func crashAfterDirectoryMkdir(
        containerRoot: URL,
        backupRoot: URL
    ) throws {
        let projectID = UUID(uuidString: "B0E8B6B4-8E1A-49C4-9E91-9B9BE0DB6E5B")!
        let project = makeProject(
            id: projectID,
            name: "Interrupted mkdir",
            directories: [makeDirectory("Library/Created")],
            rules: []
        )
        _ = try WQPatchTransaction.apply(
            project: project,
            containerRoot: containerRoot,
            backupRoot: backupRoot,
            afterDirectoryMkdir: { _ in Darwin._exit(91) }
        )
        throw TestFailure.assertion("child process unexpectedly completed mkdir interruption")
    }

    private static func crashAfterFirstDirectoryRemoval(
        projectID: UUID,
        containerRoot: URL,
        backupRoot: URL
    ) throws {
        try WQPatchTransaction.restore(
            projectID: projectID,
            containerRoot: containerRoot,
            backupRoot: backupRoot,
            afterDirectoryRemoval: { if $0 == 0 { Darwin._exit(89) } }
        )
        throw TestFailure.assertion("child process unexpectedly completed directory restore")
    }

    private static func crashAfterDirectoryQuarantine(
        projectID: UUID,
        containerRoot: URL,
        backupRoot: URL
    ) throws {
        try WQPatchTransaction.restore(
            projectID: projectID,
            containerRoot: containerRoot,
            backupRoot: backupRoot,
            afterDirectoryQuarantine: { if $0 == 0 { Darwin._exit(91) } }
        )
        throw TestFailure.assertion("child process unexpectedly completed quarantined directory removal")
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
        directories: [WQPatchDirectory] = [],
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
            directories: directories,
            rules: rules
        )
    }

    private static func makeDirectory(_ path: String) -> WQPatchDirectory {
        WQPatchDirectory(id: UUID(), bundleID: bundleID, relativePath: path)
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

    private static func resignJournal(_ journal: inout TestJournal) throws {
        var unsignedJournal = journal
        unsignedJournal.integrityTag = nil
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let payload = try encoder.encode(unsignedJournal)
        let tag = HMAC<SHA256>.authenticationCode(
            for: payload,
            using: SymmetricKey(data: testIntegrityKey)
        )
        journal.integrityTag = Data(tag)
    }

    private static func writeTestJournal(_ journal: TestJournal, to url: URL) throws {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        try encoder.encode(journal).write(to: url, options: .atomic)
        guard chmod(url.path, mode_t(0o600)) == 0 else {
            throw TestFailure.assertion("test journal permissions can be restricted")
        }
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
