import Foundation

private enum WallpaperTestFailure: Error {
    case assertion(String)
}

@main
private enum WallpaperLabTests {
    private static let collectionsExtension = WallpaperPosterLayout.collectionsExtension

    static func main() throws {
        try testImportAndInstallRestore()
        try testArchiveTraversalIsRejected()
        try testArchiveSymlinkIsRejected()
        try testMissingDescriptorTreeIsRejected()
        try testInvalidReceiptAndJournalAreRejected()
        try testUnauthorizedRootAndRestoreAreRejected()
        try testResetRetainsReceiptJournalPolicy()
        print("WallpaperLab runtime tests: PASS")
    }

    private static func testImportAndInstallRestore() throws {
        try withTemporaryDirectory { root in
            let source = root.appendingPathComponent("source", isDirectory: true)
            let descriptor = source.appendingPathComponent(
                "WallpaperDescriptors/42",
                isDirectory: true
            )
            try FileManager.default.createDirectory(at: descriptor, withIntermediateDirectories: true)
            let plist = try PropertyListSerialization.data(
                fromPropertyList: ["identifier": 42, "title": "Fixture"],
                format: .xml,
                options: 0
            )
            try plist.write(to: descriptor.appendingPathComponent("Wallpaper.plist"))
            let archive = root.appendingPathComponent("fixture.tendies")
            try run("/usr/bin/zip", arguments: ["-q", "-r", archive.path, "WallpaperDescriptors"],
                    currentDirectory: source)

            let extracted = root.appendingPathComponent("Extracted", isDirectory: true)
            let extraction = try SecureZIPArchive.extract(
                archiveURL: archive,
                destinationURL: extracted
            )
            try check(extraction.fileCount == 1, "ZIP extraction writes the real entry")
            let payload = try TendiesPackageInspector.inspectExtractedPackage(at: extracted)
            try check(
                payload.descriptors.count == 1
                    && payload.descriptors[0].extensionIdentifier == collectionsExtension,
                "tendies descriptor tree is recognized"
            )

            let posterRoot = root.appendingPathComponent("PosterBoard", isDirectory: true)
            let descriptorDirectory = posterRoot.appendingPathComponent(
                "Library/Application Support/PRBPosterExtensionDataStore/72/Extensions/" +
                    "\(collectionsExtension)/descriptors",
                isDirectory: true
            )
            try FileManager.default.createDirectory(
                at: descriptorDirectory,
                withIntermediateDirectories: true
            )
            let layout = WallpaperPosterLayout(
                generation: "72",
                storeURL: posterRoot.appendingPathComponent(
                    WallpaperLayoutScanner.storeRelativePath,
                    isDirectory: true
                ),
                extensionDescriptorDirectories: [collectionsExtension: descriptorDirectory]
            )
            let backups = root.appendingPathComponent("Backups", isDirectory: true)
            let receipt = try WallpaperInstaller.install(
                payload: payload,
                layout: layout,
                containerURL: posterRoot,
                rootValidator: { $0.standardizedFileURL == posterRoot.standardizedFileURL },
                backupRoot: backups
            )
            try check(receipt.status == .installed, "install receipt is committed")
            guard let installed = receipt.installedDescriptors.first else {
                throw WallpaperTestFailure.assertion("install receipt contains its descriptor")
            }
            let installedURL = descriptorDirectory.appendingPathComponent(
                installed.directoryName,
                isDirectory: true
            )
            try check(FileManager.default.fileExists(atPath: installedURL.path),
                      "descriptor is installed in the PosterBoard layout")
            let wrongBackups = root.appendingPathComponent("WrongBackups", isDirectory: true)
            try expectFailure("restore rejects a receipt outside its authorized backup root") {
                try WallpaperInstaller.restore(
                    receipt: receipt,
                    containerURL: posterRoot,
                    rootValidator: { $0.standardizedFileURL == posterRoot.standardizedFileURL },
                    backupRoot: wrongBackups
                )
            }
            try check(FileManager.default.fileExists(atPath: installedURL.path),
                      "rejected restore leaves the installed descriptor unchanged")
            try WallpaperInstaller.restore(
                receipt: receipt,
                containerURL: posterRoot,
                rootValidator: { $0.standardizedFileURL == posterRoot.standardizedFileURL },
                backupRoot: backups
            )
            try check(!FileManager.default.fileExists(atPath: installedURL.path),
                      "restore removes the installed descriptor")
            try check(FileManager.default.fileExists(atPath: receipt.journalURL.path),
                      "restore retains its receipt and backup journal")
        }
    }

    private static func testArchiveTraversalIsRejected() throws {
        try withTemporaryDirectory { root in
            let archive = root.appendingPathComponent("traversal.zip")
            let script = """
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("../escaped.bin", b"no")
"""
            try run("/usr/bin/env", arguments: ["python3", "-c", script, archive.path])
            let destination = root.appendingPathComponent("Extracted", isDirectory: true)
            try expectFailure("ZIP traversal entry is rejected") {
                _ = try SecureZIPArchive.extract(
                    archiveURL: archive,
                    destinationURL: destination
                )
            }
            try check(!FileManager.default.fileExists(atPath: root.appendingPathComponent("escaped.bin").path),
                      "ZIP traversal writes nothing outside extraction root")
        }
    }

    private static func testArchiveSymlinkIsRejected() throws {
        try withTemporaryDirectory { root in
            let archive = root.appendingPathComponent("symlink.zip")
            let script = """
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    info = zipfile.ZipInfo("escape.bin")
    info.create_system = 3
    info.external_attr = (0o120777 << 16)
    z.writestr(info, "target")
"""
            try run("/usr/bin/env", arguments: ["python3", "-c", script, archive.path])
            try expectFailure("ZIP symlink entry is rejected") {
                _ = try SecureZIPArchive.extract(
                    archiveURL: archive,
                    destinationURL: root.appendingPathComponent("Extracted", isDirectory: true)
                )
            }
        }
    }

    private static func testMissingDescriptorTreeIsRejected() throws {
        try withTemporaryDirectory { root in
            let package = root.appendingPathComponent("Package", isDirectory: true)
            try FileManager.default.createDirectory(at: package, withIntermediateDirectories: true)
            try expectFailure("package without descriptors is rejected") {
                _ = try TendiesPackageInspector.inspectExtractedPackage(at: package)
            }
        }
    }

    private static func testInvalidReceiptAndJournalAreRejected() throws {
        try withTemporaryDirectory { root in
            let posterRoot = root.appendingPathComponent("PosterBoard", isDirectory: true)
            let backups = root.appendingPathComponent("Backups", isDirectory: true)
            let id = UUID()
            let receiptDirectory = backups.appendingPathComponent(id.uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: receiptDirectory, withIntermediateDirectories: true)
            let receipt = WallpaperInstallReceipt(
                id: id,
                createdAt: Date(),
                generation: "72",
                originalDescriptorNames: [:],
                installedDescriptors: [],
                status: .installed,
                backupDirectoryURL: receiptDirectory
            )
            try expectFailure("receipt without a matching journal is rejected") {
                try WallpaperInstaller.restore(
                    receipt: receipt,
                    containerURL: posterRoot,
                    rootValidator: { _ in true },
                    backupRoot: backups
                )
            }

            let corrupted = receiptDirectory.appendingPathComponent("receipt.plist")
            try Data("not a plist".utf8).write(to: corrupted)
            try expectFailure("malformed receipt journal is rejected") {
                try WallpaperInstaller.restore(
                    receipt: receipt,
                    containerURL: posterRoot,
                    rootValidator: { _ in true },
                    backupRoot: backups
                )
            }
        }
    }

    private static func testUnauthorizedRootAndRestoreAreRejected() throws {
        try withTemporaryDirectory { root in
            let posterRoot = root.appendingPathComponent("PosterBoard", isDirectory: true)
            let backups = root.appendingPathComponent("Backups", isDirectory: true)
            let id = UUID()
            let receiptDirectory = backups.appendingPathComponent(id.uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: receiptDirectory, withIntermediateDirectories: true)
            let receipt = WallpaperInstallReceipt(
                id: id,
                createdAt: Date(),
                generation: "72",
                originalDescriptorNames: [:],
                installedDescriptors: [],
                status: .installed,
                backupDirectoryURL: receiptDirectory
            )
            try expectFailure("root validator rejects unauthorized PosterBoard access") {
                try WallpaperInstaller.restore(
                    receipt: receipt,
                    containerURL: posterRoot,
                    rootValidator: { _ in false },
                    backupRoot: backups
                )
            }
        }
    }

    private static func testResetRetainsReceiptJournalPolicy() throws {
        try withTemporaryDirectory { root in
            let posterRoot = root.appendingPathComponent("PosterBoard", isDirectory: true)
            let backups = root.appendingPathComponent("Backups", isDirectory: true)
            let descriptorDirectory = posterRoot.appendingPathComponent(
                "Library/Application Support/PRBPosterExtensionDataStore/72/Extensions/" +
                    "\(collectionsExtension)/descriptors",
                isDirectory: true
            )
            try FileManager.default.createDirectory(at: descriptorDirectory, withIntermediateDirectories: true)
            let customName = "12345678-1234-4ABC-8DEF-1234567890AB"
            let customDirectory = descriptorDirectory.appendingPathComponent(
                customName,
                isDirectory: true
            )
            try FileManager.default.createDirectory(at: customDirectory, withIntermediateDirectories: true)
            try PropertyListSerialization.data(
                fromPropertyList: ["identifier": 1234],
                format: .xml,
                options: 0
            ).write(to: customDirectory.appendingPathComponent("Wallpaper.plist"))

            let unrelatedDirectory = descriptorDirectory.appendingPathComponent(
                "9999-EF0A-9999",
                isDirectory: true
            )
            try FileManager.default.createDirectory(at: unrelatedDirectory, withIntermediateDirectories: true)

            try FileManager.default.createDirectory(at: backups, withIntermediateDirectories: true)
            let receiptID = UUID()
            let receiptDirectory = backups.appendingPathComponent(receiptID.uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: receiptDirectory, withIntermediateDirectories: true)
            let receipt = WallpaperInstallReceipt(
                id: receiptID,
                createdAt: Date(),
                generation: "72",
                originalDescriptorNames: [:],
                installedDescriptors: [
                    WallpaperInstalledDescriptor(
                        extensionIdentifier: collectionsExtension,
                        directoryName: customName,
                        byteCount: 0
                    )
                ],
                status: .installed,
                backupDirectoryURL: receiptDirectory
            )
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            try encoder.encode(receipt).write(to: receipt.journalURL, options: .atomic)

            let layout = WallpaperPosterLayout(
                generation: "72",
                storeURL: posterRoot.appendingPathComponent(WallpaperLayoutScanner.storeRelativePath),
                extensionDescriptorDirectories: [collectionsExtension: descriptorDirectory]
            )
            let removed = try WallpaperInstaller.resetCustomDescriptors(
                layout: layout,
                containerURL: posterRoot,
                rootValidator: { $0.standardizedFileURL == posterRoot.standardizedFileURL },
                backupRoot: backups
            )
            try check(removed == 1, "reset removes exactly the identified custom descriptor")
            try check(!FileManager.default.fileExists(atPath: customDirectory.path),
                      "reset removes the receipt-owned custom descriptor directory")
            try check(FileManager.default.fileExists(atPath: unrelatedDirectory.path),
                      "reset preserves unrelated custom descriptor directories")
        }
    }

    private static func run(
        _ executable: String,
        arguments: [String],
        currentDirectory: URL? = nil
    ) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.currentDirectoryURL = currentDirectory
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw WallpaperTestFailure.assertion("\(executable) exited with \(process.terminationStatus)")
        }
    }

    private static func withTemporaryDirectory(_ body: (URL) throws -> Void) throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("WallpaperLabTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        try body(root)
    }

    private static func expectFailure(
        _ description: String,
        _ operation: () throws -> Void
    ) throws {
        do {
            try operation()
        } catch {
            return
        }
        throw WallpaperTestFailure.assertion("expected failure: \(description)")
    }

    private static func check(_ condition: Bool, _ description: String) throws {
        guard condition else { throw WallpaperTestFailure.assertion(description) }
    }
}
