import Foundation
import Darwin

struct WallpaperAccessReport: Equatable {
    let layout: WallpaperPosterLayout
    let descriptorCount: Int
    let customDescriptorCount: Int
    let canInstall: Bool
    let deniedExtensionIdentifiers: [String]
}

enum WallpaperAccessProbe {
    static func probe(
        containerURL: URL,
        rootValidator: WallpaperLayoutScanner.RootValidator,
        requiredExtensionIdentifiers: Set<String>? = nil,
        fileManager: FileManager = .default
    ) throws -> WallpaperAccessReport {
        let layout = try WallpaperLayoutScanner.scan(
            containerURL: containerURL,
            rootValidator: rootValidator,
            fileManager: fileManager
        )
        var descriptorCount = 0
        var customDescriptorCount = 0
        for descriptorDirectory in layout.extensionDescriptorDirectories.values {
            let children = try fileManager.contentsOfDirectory(
                at: descriptorDirectory,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey]
            )
            for child in children {
                let name = child.lastPathComponent
                if name.hasPrefix(".") && !name.hasPrefix(".3105-wallpaper-") { continue }
                let values = try child.resourceValues(
                    forKeys: [.isDirectoryKey, .isSymbolicLinkKey]
                )
                guard values.isSymbolicLink != true else {
                    throw WallpaperLabError.symbolicLinkUnsupported
                }
                guard values.isDirectory == true else { continue }
                descriptorCount += 1
                if WallpaperDescriptorIdentity.isCustom(at: child, fileManager: fileManager) {
                    customDescriptorCount += 1
                }
            }
        }

        let requiredIdentifiers: [String]
        if let requiredExtensionIdentifiers {
            requiredIdentifiers = requiredExtensionIdentifiers.sorted()
        } else if layout.supportsCollections {
            requiredIdentifiers = [WallpaperPosterLayout.collectionsExtension]
        } else {
            requiredIdentifiers = layout.extensionDescriptorDirectories.keys.sorted()
        }
        var deniedIdentifiers = requiredIdentifiers.filter {
            layout.extensionDescriptorDirectories[$0] == nil
        }

        for identifier in requiredIdentifiers where !deniedIdentifiers.contains(identifier) {
            guard let descriptorDirectory = layout.extensionDescriptorDirectories[identifier] else {
                continue
            }

            let probeURL = descriptorDirectory.appendingPathComponent(
                ".3105-wallpaper-probe-\(UUID().uuidString)",
                isDirectory: true
            )
            let created = mkdir(probeURL.path, 0o700) == 0
            if created {
                let descriptor = open(
                    probeURL.path,
                    O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
                )
                if descriptor >= 0 { close(descriptor) }
                let removed = rmdir(probeURL.path) == 0
                if !removed && fileManager.fileExists(atPath: probeURL.path) {
                    try fileManager.removeItem(at: probeURL)
                }
                if descriptor < 0 || !removed {
                    deniedIdentifiers.append(identifier)
                }
            } else {
                deniedIdentifiers.append(identifier)
            }
        }

        return WallpaperAccessReport(
            layout: layout,
            descriptorCount: descriptorCount,
            customDescriptorCount: customDescriptorCount,
            canInstall: !requiredIdentifiers.isEmpty
                && deniedIdentifiers.isEmpty,
            deniedExtensionIdentifiers: deniedIdentifiers
        )
    }
}

enum WallpaperDeviceAccessService {
    private static let operationsLock = NSLock()

    private static func withOperationsLock<T>(_ operation: () throws -> T) throws -> T {
        operationsLock.lock()
        defer { operationsLock.unlock() }
        var fileDescriptor: Int32 = -1
        var lockURL: URL?
        do {
            let backupRoot = try WallpaperPackageStore.backupRoot()
            lockURL = backupRoot.appendingPathComponent(".wallpaperlab.operations.lock")
        } catch {
            throw WallpaperLabError.recoveryRequired
        }
        guard let lockURL else { throw WallpaperLabError.recoveryRequired }
        fileDescriptor = lockURL.path.withCString { path in
            open(path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
        }
        guard fileDescriptor >= 0 else { throw WallpaperLabError.accessDenied }
        defer {
            _ = flock(fileDescriptor, LOCK_UN)
            close(fileDescriptor)
        }
        while flock(fileDescriptor, LOCK_EX) != 0 {
            guard errno == EINTR else { throw WallpaperLabError.recoveryRequired }
        }
        return try operation()
    }

    static func report(
        requiredExtensionIdentifiers: Set<String>? = nil
    ) throws -> WallpaperAccessReport {
        try withOperationsLock {
            try reportUnlocked(
                requiredExtensionIdentifiers: requiredExtensionIdentifiers
            )
        }
    }

    private static func reportUnlocked(
        requiredExtensionIdentifiers: Set<String>?
    ) throws -> WallpaperAccessReport {
        let containerURL = try posterBoardContainerURL()
        return try WallpaperAccessProbe.probe(
            containerURL: containerURL,
            rootValidator: { isPosterBoardContainer($0) },
            requiredExtensionIdentifiers: requiredExtensionIdentifiers
        )
    }

    static func install(
        _ package: WallpaperStagedPackage
    ) throws -> WallpaperInstallReceipt {
        return try withOperationsLock {
        let requiredExtensions = Set(
            package.payload.descriptors.map(\.extensionIdentifier)
        )
        let currentReport = try reportUnlocked(
            requiredExtensionIdentifiers: requiredExtensions
        )
        guard currentReport.canInstall else {
            throw WallpaperLabError.accessDenied
        }
        let containerURL = try posterBoardContainerURL()
        let backupRoot = try WallpaperPackageStore.backupRoot()
        let receipt = try WallpaperInstaller.install(
            payload: package.payload,
            layout: currentReport.layout,
            containerURL: containerURL,
            rootValidator: { isPosterBoardContainer($0) },
            backupRoot: backupRoot
        )
        do {
            try WallpaperPackageStore.delete(package)
        } catch {
            wq_log_message("wallpaper: staged package leftover after apply")
        }
        return receipt
        }
    }

    static func resetCustomCollections() throws -> Int {
        try withOperationsLock {
        let currentReport = try reportUnlocked(requiredExtensionIdentifiers: nil)
        guard currentReport.canInstall else {
            throw WallpaperLabError.accessDenied
        }
        let containerURL = try posterBoardContainerURL()
        let backupRoot = try WallpaperPackageStore.backupRoot()
        let removed = try WallpaperInstaller.resetCustomDescriptors(
            layout: currentReport.layout,
            containerURL: containerURL,
            rootValidator: { isPosterBoardContainer($0) },
            backupRoot: backupRoot
        )
        return removed
        }
    }

    static func restore(receiptID: UUID) throws -> WallpaperInstallReceipt {
        try withOperationsLock {
        let backupRoot = try WallpaperPackageStore.backupRoot()
        guard let receipt = WallpaperInstaller.receipts(in: backupRoot).first(where: {
            $0.id == receiptID && ($0.status == .installed || $0.status == .preparing)
        }) else {
            throw WallpaperLabError.restoreFailed
        }
        let requiredExtensions = Set(receipt.installedDescriptors.map(\.extensionIdentifier))
        let currentReport = try reportUnlocked(
            requiredExtensionIdentifiers: requiredExtensions
        )
        guard currentReport.canInstall else { throw WallpaperLabError.accessDenied }
        let containerURL = try posterBoardContainerURL()
        try WallpaperInstaller.restore(
            receipt: receipt,
            containerURL: containerURL,
            rootValidator: { isPosterBoardContainer($0) },
            backupRoot: backupRoot
        )
        var restored = receipt
        restored.status = .restored
        return restored
        }
    }

    static func receipts() throws -> [WallpaperInstallReceipt] {
        try withOperationsLock {
            WallpaperInstaller.receipts(in: try WallpaperPackageStore.backupRoot())
        }
    }

    private static func posterBoardContainerURL() throws -> URL {
        var paths = wq_ls_container_paths(nil)
        if paths == nil {
            wq_load_display_names()
            paths = wq_ls_container_paths(nil)
        }
        guard let paths else { throw WallpaperLabError.accessDenied }
        for path in paths where wq_bundle_id_for_container(path) == "com.apple.PosterBoard" {
            guard wq_grant(path) else { continue }
            return URL(fileURLWithPath: path, isDirectory: true).standardizedFileURL
        }
        throw WallpaperLabError.accessDenied
    }

    private static func isPosterBoardContainer(_ url: URL) -> Bool {
        url.isFileURL
            && url.standardizedFileURL.path != "/"
            && wq_bundle_id_for_container(url.standardizedFileURL.path) == "com.apple.PosterBoard"
    }
}

struct WallpaperStagedPackage: Identifiable, Equatable {
    let id: UUID
    let displayName: String
    let repositoryIdentity: String?
    let packageDirectoryURL: URL
    let archiveURL: URL
    let extractedURL: URL
    let payload: TendiesPayload
    let importedAt: Date
}

enum WallpaperPackageStore {
    private static let archiveName = "wallpaper.tendies"
    private static let extractedName = "Extracted"
    private static let metadataName = "metadata.plist"

    static func stagingRoot(fileManager: FileManager = .default) throws -> URL {
        let base = try applicationSupportURL(fileManager: fileManager)
        let url = base.appendingPathComponent("WallpaperLab/Packages", isDirectory: true)
        try createApprovedDirectory(url, fileManager: fileManager)
        return url
    }

    static func backupRoot(fileManager: FileManager = .default) throws -> URL {
        let base = try applicationSupportURL(fileManager: fileManager)
        let url = base.appendingPathComponent("WallpaperLab/Backups", isDirectory: true)
        try createApprovedDirectory(url, fileManager: fileManager)
        return url
    }

    static func importPackage(
        from sourceURL: URL,
        displayName: String? = nil,
        repositoryIdentity: String? = nil,
        fileManager: FileManager = .default
    ) throws -> WallpaperStagedPackage {
        guard sourceURL.pathExtension.lowercased() == "tendies" else {
            throw WallpaperLabError.unsupportedPackage
        }
        let didAccess = sourceURL.startAccessingSecurityScopedResource()
        defer {
            if didAccess { sourceURL.stopAccessingSecurityScopedResource() }
        }
        let values = try sourceURL.resourceValues(
            forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]
        )
        guard values.isRegularFile == true,
              values.isSymbolicLink != true else {
            throw WallpaperLabError.symbolicLinkUnsupported
        }
        let size = Int64(values.fileSize ?? 0)
        guard size > 0, size <= WallpaperLabLimits.maximumArchiveBytes else {
            throw WallpaperLabError.packageTooLarge
        }
        let resolvedDisplayName = (
            displayName ?? sourceURL.deletingPathExtension().lastPathComponent
        ).trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValidMetadataText(resolvedDisplayName, maximumBytes: 255),
              repositoryIdentity.map({
                  isValidMetadataText($0, maximumBytes: 4_096)
              }) ?? true else {
            throw WallpaperLabError.unsupportedPackage
        }

        let root = try stagingRoot(fileManager: fileManager)
        let id = UUID()
        let importingURL = root.appendingPathComponent(
            ".importing-\(id.uuidString)",
            isDirectory: true
        )
        let finalURL = root.appendingPathComponent(id.uuidString, isDirectory: true)
        do {
            try fileManager.createDirectory(
                at: importingURL,
                withIntermediateDirectories: false
            )
            let archiveURL = importingURL.appendingPathComponent(archiveName)
            try fileManager.copyItem(at: sourceURL, to: archiveURL)
            let extractedURL = importingURL.appendingPathComponent(
                extractedName,
                isDirectory: true
            )
            _ = try SecureZIPArchive.extract(
                archiveURL: archiveURL,
                destinationURL: extractedURL,
                fileManager: fileManager
            )
            _ = try TendiesPackageInspector.inspectExtractedPackage(
                at: extractedURL,
                fileManager: fileManager
            )
            let metadata = PackageMetadata(
                id: id,
                displayName: resolvedDisplayName,
                repositoryIdentity: repositoryIdentity,
                importedAt: Date()
            )
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            try encoder.encode(metadata).write(
                to: importingURL.appendingPathComponent(metadataName),
                options: .atomic
            )
            guard rename(importingURL.path, finalURL.path) == 0 else {
                throw WallpaperLabError.unsafeArchive
            }
            let importedPackage = try loadPackage(
                at: finalURL,
                fileManager: fileManager
            )
            if let repositoryIdentity {
                for existingPackage in packages(fileManager: fileManager)
                where existingPackage.id != importedPackage.id
                    && existingPackage.repositoryIdentity == repositoryIdentity {
                    try? delete(existingPackage, fileManager: fileManager)
                }
            }
            return importedPackage
        } catch let error as WallpaperLabError {
            try? fileManager.removeItem(at: importingURL)
            try? fileManager.removeItem(at: finalURL)
            throw error
        } catch {
            try? fileManager.removeItem(at: importingURL)
            try? fileManager.removeItem(at: finalURL)
            throw WallpaperLabError.unsupportedPackage
        }
    }

    static func packages(fileManager: FileManager = .default) -> [WallpaperStagedPackage] {
        guard let root = try? stagingRoot(fileManager: fileManager),
              let directories = try? fileManager.contentsOfDirectory(
                at: root,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: [.skipsHiddenFiles]
              ) else { return [] }
        return directories.compactMap { directory in
            guard UUID(uuidString: directory.lastPathComponent) != nil else { return nil }
            return try? loadPackage(at: directory, fileManager: fileManager)
        }.sorted { $0.importedAt > $1.importedAt }
    }

    static func packagesChecked(
        fileManager: FileManager = .default
    ) throws -> [WallpaperStagedPackage] {
        let root = try stagingRoot(fileManager: fileManager)
        let directories = try fileManager.contentsOfDirectory(
            at: root,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
            options: [.skipsHiddenFiles]
        )
        var result: [WallpaperStagedPackage] = []
        for directory in directories where UUID(uuidString: directory.lastPathComponent) != nil {
            let values = try directory.resourceValues(
                forKeys: [.isDirectoryKey, .isSymbolicLinkKey]
            )
            guard values.isDirectory == true, values.isSymbolicLink != true else {
                throw WallpaperLabError.symbolicLinkUnsupported
            }
            result.append(try loadPackage(at: directory, fileManager: fileManager))
        }
        return result.sorted { $0.importedAt > $1.importedAt }
    }

    static func contains(
        repositoryIdentity: String,
        fileManager: FileManager = .default
    ) -> Bool {
        packages(fileManager: fileManager).contains {
            $0.repositoryIdentity == repositoryIdentity
        }
    }

    static func delete(
        _ package: WallpaperStagedPackage,
        fileManager: FileManager = .default
    ) throws {
        let root = try stagingRoot(fileManager: fileManager)
        guard package.packageDirectoryURL.deletingLastPathComponent().standardizedFileURL
                == root.standardizedFileURL,
              package.packageDirectoryURL.lastPathComponent == package.id.uuidString else {
            throw WallpaperLabError.unsafeArchive
        }
        try WallpaperLayoutScanner.validateDirectory(
            package.packageDirectoryURL,
            fileManager: fileManager
        )
        try fileManager.removeItem(at: package.packageDirectoryURL)
    }

    private static func loadPackage(
        at directory: URL,
        fileManager: FileManager
    ) throws -> WallpaperStagedPackage {
        try WallpaperLayoutScanner.validateDirectory(directory, fileManager: fileManager)
        let metadataURL = directory.appendingPathComponent(metadataName)
        let metadataValues = try metadataURL.resourceValues(
            forKeys: [.isRegularFileKey, .isSymbolicLinkKey]
        )
        guard metadataValues.isRegularFile == true,
              metadataValues.isSymbolicLink != true else {
            throw WallpaperLabError.unsupportedPackage
        }
        let metadataData = try Data(contentsOf: metadataURL)
        let metadata = try PropertyListDecoder().decode(PackageMetadata.self, from: metadataData)
        guard directory.lastPathComponent == metadata.id.uuidString,
              !metadata.displayName.isEmpty,
              metadata.displayName.utf8.count <= 255 else {
            throw WallpaperLabError.unsupportedPackage
        }
        let archiveURL = directory.appendingPathComponent(archiveName)
        let archiveValues = try archiveURL.resourceValues(
            forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]
        )
        guard archiveValues.isRegularFile == true,
              archiveValues.isSymbolicLink != true,
              Int64(archiveValues.fileSize ?? 0) > 0,
              Int64(archiveValues.fileSize ?? 0) <= WallpaperLabLimits.maximumArchiveBytes else {
            throw WallpaperLabError.unsupportedPackage
        }
        let extractedURL = directory.appendingPathComponent(extractedName, isDirectory: true)
        let payload = try TendiesPackageInspector.inspectExtractedPackage(
            at: extractedURL,
            fileManager: fileManager
        )
        return WallpaperStagedPackage(
            id: metadata.id,
            displayName: metadata.displayName,
            repositoryIdentity: metadata.repositoryIdentity,
            packageDirectoryURL: directory,
            archiveURL: archiveURL,
            extractedURL: extractedURL,
            payload: payload,
            importedAt: metadata.importedAt
        )
    }

    private static func applicationSupportURL(fileManager: FileManager) throws -> URL {
        guard let url = fileManager.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first else {
            throw WallpaperLabError.accessDenied
        }
        try createApprovedDirectory(url, fileManager: fileManager)
        return url
    }

    private static func createApprovedDirectory(
        _ url: URL,
        fileManager: FileManager
    ) throws {
        if fileManager.fileExists(atPath: url.path) {
            try WallpaperLayoutScanner.validateDirectory(url, fileManager: fileManager)
        } else {
            try fileManager.createDirectory(at: url, withIntermediateDirectories: true)
        }
    }

    private static func isValidMetadataText(
        _ value: String,
        maximumBytes: Int
    ) -> Bool {
        !value.isEmpty
            && value.utf8.count <= maximumBytes
            && !value.unicodeScalars.contains(
                where: CharacterSet.controlCharacters.contains
            )
    }
}

private struct PackageMetadata: Codable {
    let id: UUID
    let displayName: String
    let repositoryIdentity: String?
    let importedAt: Date
}
