import Foundation

@objc(WQWallpaperLabManager)
public final class WQWallpaperLabManager: NSObject {
    @objc(importPackageAtPath:error:)
    public static func importPackage(atPath path: String, errorPointer: NSErrorPointer) -> String? {
        do {
            let package = try WallpaperPackageStore.importPackage(
                from: URL(fileURLWithPath: path)
            )
            return package.packageDirectoryURL.path
        } catch let caughtError {
            record(caughtError, errorPointer: errorPointer, code: 1)
            return nil
        }
    }

    @objc(packagesWithError:)
    public static func packages(errorPointer: NSErrorPointer) -> NSArray? {
        do {
            return try WallpaperPackageStore.packagesChecked().map(packageRecord) as NSArray
        } catch let caughtError {
            record(caughtError, errorPointer: errorPointer, code: 2)
            return nil
        }
    }

    @objc(accessReportWithError:)
    public static func accessReport(errorPointer: NSErrorPointer) -> NSDictionary? {
        do {
            return accessRecord(try WallpaperDeviceAccessService.report()) as NSDictionary
        } catch let caughtError {
            record(caughtError, errorPointer: errorPointer, code: 3)
            return nil
        }
    }

    @objc(installPackageAtPath:error:)
    public static func installPackage(atPath path: String, errorPointer: NSErrorPointer) -> NSDictionary? {
        do {
            let requestedURL = URL(fileURLWithPath: path).standardizedFileURL
            guard let package = try WallpaperPackageStore.packagesChecked().first(where: {
                $0.packageDirectoryURL.standardizedFileURL == requestedURL
            }) else {
                throw WallpaperLabError.unsupportedPackage
            }
            return receiptRecord(try WallpaperDeviceAccessService.install(package)) as NSDictionary
        } catch let caughtError {
            record(caughtError, errorPointer: errorPointer, code: 4)
            return nil
        }
    }

    @objc(deletePackageAtPath:error:)
    public static func deletePackage(atPath path: String, errorPointer: NSErrorPointer) -> Bool {
        do {
            let requestedURL = URL(fileURLWithPath: path).standardizedFileURL
            guard let package = try WallpaperPackageStore.packagesChecked().first(where: {
                $0.packageDirectoryURL.standardizedFileURL == requestedURL
            }) else {
                throw WallpaperLabError.unsupportedPackage
            }
            try WallpaperPackageStore.delete(package)
            return true
        } catch let caughtError {
            record(caughtError, errorPointer: errorPointer, code: 5)
            return false
        }
    }

    @objc(resetCustomDescriptorsWithError:)
    public static func resetCustomDescriptors(errorPointer: NSErrorPointer) -> NSNumber? {
        do {
            return NSNumber(value: try WallpaperDeviceAccessService.resetCustomCollections())
        } catch let caughtError {
            record(caughtError, errorPointer: errorPointer, code: 6)
            return nil
        }
    }

    @objc(receiptsWithError:)
    public static func receipts(errorPointer: NSErrorPointer) -> NSArray? {
        do {
            return try WallpaperDeviceAccessService.receipts().map(receiptRecord) as NSArray
        } catch let caughtError {
            record(caughtError, errorPointer: errorPointer, code: 7)
            return nil
        }
    }

    @objc(restoreReceiptWithID:error:)
    public static func restoreReceipt(id: String, errorPointer: NSErrorPointer) -> NSDictionary? {
        do {
            guard let receiptID = UUID(uuidString: id) else {
                throw WallpaperLabError.restoreFailed
            }
            return receiptRecord(try WallpaperDeviceAccessService.restore(
                receiptID: receiptID
            )) as NSDictionary
        } catch let caughtError {
            record(caughtError, errorPointer: errorPointer, code: 8)
            return nil
        }
    }

    private static func packageRecord(_ package: WallpaperStagedPackage) -> [String: Any] {
        [
            "id": package.id.uuidString,
            "displayName": package.displayName,
            "path": package.packageDirectoryURL.path,
            "descriptorCount": package.payload.descriptors.count,
            "fileCount": package.payload.fileCount,
            "totalBytes": package.payload.totalBytes,
            "importedAt": package.importedAt
        ]
    }

    private static func receiptRecord(_ receipt: WallpaperInstallReceipt) -> [String: Any] {
        [
            "id": receipt.id.uuidString,
            "createdAt": receipt.createdAt,
            "generation": receipt.generation,
            "status": receipt.status.rawValue,
            "installedDescriptorCount": receipt.installedDescriptors.count
        ]
    }

    private static func accessRecord(_ report: WallpaperAccessReport) -> [String: Any] {
        [
            "canInstall": report.canInstall,
            "generation": report.layout.generation,
            "descriptorCount": report.descriptorCount,
            "customDescriptorCount": report.customDescriptorCount,
            "deniedExtensions": report.deniedExtensionIdentifiers
        ]
    }

    private static func record(
        _ error: Error,
        errorPointer: NSErrorPointer,
        code: Int
    ) {
        errorPointer?.pointee = NSError(
            domain: "WQWallpaperLab",
            code: code,
            userInfo: [NSLocalizedDescriptionKey: error.localizedDescription]
        )
    }
}
