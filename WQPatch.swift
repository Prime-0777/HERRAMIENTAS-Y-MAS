import Foundation
import CryptoKit
import CommonCrypto
import Security

private enum WQPatchError: Error {
    case invalidProject
    case invalidBundle
    case unsafePath
    case unsupportedFormat
    case unsupportedVersion
    case invalidPassword
    case cannotCreate
}

private struct WQPatchRule: Codable, Hashable {
    let id: UUID
    let bundleID: String
    let relativePath: String
    let replacementFilename: String
    let replacementData: Data
}

private struct WQPatchDirectory: Codable, Hashable {
    let id: UUID
    let bundleID: String
    let relativePath: String
}

private struct WQPatchProject: Codable, Hashable {
    let id: UUID
    let name: String
    let author: String
    let isPrivate: Bool
    let createdAt: Date
    let updatedAt: Date
    let bundleIdentifiers: [String]
    let directories: [WQPatchDirectory]
    let rules: [WQPatchRule]
}

private struct WQPatchEnvelope: Codable {
    let schemaVersion: Int
    let keyAADVersion: Int?
    let packageID: UUID
    let isPasswordProtected: Bool
    let kdfSalt: Data?
    let kdfIterations: Int?
    let wrappedContentKey: Data?
    let publicContentKey: Data?
    let keyFingerprint: Data
    let encryptedPayload: Data
}

private struct WQPatchPayload: Codable {
    let project: WQPatchProject
    let replacementDigests: [String: Data]
}

private enum WQPatchCodec {
    static let magic = Data("3105PATCH\0".utf8)

    static func canonicalBundle(_ value: String) throws -> String {
        let bundle = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard bundle.count <= 255,
              UUID(uuidString: bundle) == nil,
              !bundle.contains("/"), !bundle.contains("\\") else {
            throw WQPatchError.invalidBundle
        }
        let parts = bundle.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { throw WQPatchError.invalidBundle }
        for part in parts {
            let text = String(part)
            guard !text.isEmpty,
                  text.first != "-", text.last != "-",
                  text.unicodeScalars.allSatisfy({ scalar in
                      let value = scalar.value
                      return (48...57).contains(value) || (65...90).contains(value) || (97...122).contains(value) || value == 45
                  }) else {
                throw WQPatchError.invalidBundle
            }
        }
        return bundle
    }

    static func canonicalRelative(_ value: String) throws -> String {
        let path = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !path.isEmpty, path.utf8.count <= 4096,
              !path.hasPrefix("/"), !path.contains("\\"), !path.contains("//") else {
            throw WQPatchError.unsafePath
        }
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            throw WQPatchError.unsafePath
        }
        return components.joined(separator: "/")
    }

    static func randomData(_ count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { bytes -> OSStatus in
            guard let baseAddress = bytes.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, baseAddress)
        }
        guard status == errSecSuccess else { throw WQPatchError.cannotCreate }
        return data
    }

    static func seal(_ plaintext: Data, key: Data, aad: Data) throws -> Data {
        let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), authenticating: aad)
        return sealed.combined ?? Data()
    }

    static func open(_ ciphertext: Data, key: Data, aad: Data) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }

    static func fingerprint(_ key: Data) -> Data {
        Data(SHA256.hash(data: key))
    }

    static func deriveKey(password: String, salt: Data, iterations: Int) throws -> Data {
        let passwordBytes = Array(password.utf8)
        var output = Data(count: 32)
        let status = output.withUnsafeMutableBytes { outputBuffer in
            passwordBytes.withUnsafeBytes { passwordBuffer in
                salt.withUnsafeBytes { saltBuffer in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBuffer.bindMemory(to: Int8.self).baseAddress,
                        passwordBytes.count,
                        saltBuffer.bindMemory(to: UInt8.self).baseAddress,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(iterations),
                        outputBuffer.bindMemory(to: UInt8.self).baseAddress,
                        32
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw WQPatchError.invalidPassword }
        return output
    }

    static func keyAAD(_ packageID: UUID, version: Int) -> Data {
        Data("3105PATCH/v\(version)/key/\(packageID.uuidString)".utf8)
    }

    static func payloadAAD(_ packageID: UUID, version: Int) -> Data {
        Data("3105PATCH/v\(version)/payload/\(packageID.uuidString)".utf8)
    }

    static func encode(project: WQPatchProject, password: String?, schemaVersion: Int = 3) throws -> Data {
        let contentKey = try randomData(32)
        let digests = Dictionary(uniqueKeysWithValues: project.rules.map {
            ($0.id.uuidString, Data(SHA256.hash(data: $0.replacementData)))
        })
        let payload = WQPatchPayload(project: project, replacementDigests: digests)
        let payloadEncoder = PropertyListEncoder()
        payloadEncoder.outputFormat = .binary
        let payloadData = try payloadEncoder.encode(payload)
        let encryptedPayload = try seal(payloadData, key: contentKey, aad: payloadAAD(project.id, version: schemaVersion))
        let protected = !(password ?? "").isEmpty
        let salt: Data?
        let iterations: Int?
        let wrappedKey: Data?
        let publicKey: Data?
        if protected, let password {
            guard password.utf8.count <= 1024 else { throw WQPatchError.invalidPassword }
            let actualSalt = try randomData(16)
            let actualIterations = 250_000
            let wrappingKey = try deriveKey(password: password, salt: actualSalt, iterations: actualIterations)
            let actualWrappedKey = try seal(contentKey, key: wrappingKey, aad: keyAAD(project.id, version: schemaVersion))
            salt = actualSalt
            iterations = actualIterations
            wrappedKey = actualWrappedKey
            publicKey = nil
        } else {
            salt = nil
            iterations = nil
            wrappedKey = nil
            publicKey = contentKey
        }

        let envelope = WQPatchEnvelope(
            schemaVersion: schemaVersion,
            keyAADVersion: protected ? schemaVersion : nil,
            packageID: project.id,
            isPasswordProtected: protected,
            kdfSalt: salt,
            kdfIterations: iterations,
            wrappedContentKey: wrappedKey,
            publicContentKey: publicKey,
            keyFingerprint: fingerprint(contentKey),
            encryptedPayload: encryptedPayload
        )
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        var result = magic
        result.append(try encoder.encode(envelope))
        return result
    }

    static func inspect(_ data: Data) throws -> (UUID, Int) {
        guard data.count > magic.count, data.prefix(magic.count) == magic else {
            throw WQPatchError.unsupportedFormat
        }
        let envelope = try PropertyListDecoder().decode(WQPatchEnvelope.self, from: Data(data.dropFirst(magic.count)))
        guard (1...3).contains(envelope.schemaVersion) else { throw WQPatchError.unsupportedVersion }
        return (envelope.packageID, envelope.schemaVersion)
    }

    static func decode(_ data: Data, password: String? = nil) throws -> WQPatchProject {
        guard data.count > magic.count, data.prefix(magic.count) == magic else {
            throw WQPatchError.unsupportedFormat
        }
        let envelope: WQPatchEnvelope
        do {
            envelope = try PropertyListDecoder().decode(WQPatchEnvelope.self, from: Data(data.dropFirst(magic.count)))
        } catch {
            throw WQPatchError.invalidPassword
        }
        guard (1...3).contains(envelope.schemaVersion), envelope.keyFingerprint.count == 32 else {
            throw envelope.schemaVersion > 3 ? WQPatchError.unsupportedVersion : WQPatchError.invalidPassword
        }
        let contentKey: Data
        if envelope.isPasswordProtected {
            guard let password, !password.isEmpty,
                  let salt = envelope.kdfSalt, salt.count == 16,
                  let iterations = envelope.kdfIterations,
                  let wrappedKey = envelope.wrappedContentKey,
                  (100_000...1_000_000).contains(iterations) else {
                throw WQPatchError.invalidPassword
            }
            let wrappingKey = try deriveKey(password: password, salt: salt, iterations: iterations)
            contentKey = try open(wrappedKey, key: wrappingKey, aad: keyAAD(
                envelope.packageID,
                version: envelope.keyAADVersion ?? envelope.schemaVersion
            ))
        } else {
            guard let publicKey = envelope.publicContentKey,
                  publicKey.count == 32 else { throw WQPatchError.invalidPassword }
            contentKey = publicKey
        }
        guard contentKey.count == 32, fingerprint(contentKey) == envelope.keyFingerprint else {
            throw WQPatchError.invalidPassword
        }
        let payloadData = try open(envelope.encryptedPayload,
                                   key: contentKey,
                                   aad: payloadAAD(envelope.packageID, version: envelope.schemaVersion))
        let payload = try PropertyListDecoder().decode(WQPatchPayload.self, from: payloadData)
        guard payload.project.id == envelope.packageID,
              payload.replacementDigests.count == payload.project.rules.count else {
            throw WQPatchError.invalidPassword
        }
        for rule in payload.project.rules {
            let digest = Data(SHA256.hash(data: rule.replacementData))
            guard payload.replacementDigests[rule.id.uuidString] == digest else {
                throw WQPatchError.invalidPassword
            }
        }
        return payload.project
    }
}

@objc(WQPatchManager)
public final class WQPatchManager: NSObject {
    @objc(createPatchWithContainer:bundleID:selectedPaths:name:password:error:)
    public static func createPatch(container: String,
                                         bundleID: String,
                                         selectedPaths: [String],
                                         name: String,
                                         password: String,
                                         error: NSErrorPointer) -> String? {
        do {
            let bundle = try WQPatchCodec.canonicalBundle(bundleID)
            let containerURL = URL(fileURLWithPath: container, isDirectory: true).standardizedFileURL
            var rules: [WQPatchRule] = []
            var directories: [WQPatchDirectory] = []

            for selected in selectedPaths {
                let url = URL(fileURLWithPath: selected, isDirectory: false).standardizedFileURL
                let root = containerURL.path
                guard url.path.hasPrefix(root + "/") else { throw WQPatchError.unsafePath }
                let relative = String(url.path.dropFirst(root.count + 1))
                var isDirectory: ObjCBool = false
                guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory) else {
                    throw WQPatchError.invalidProject
                }
                if isDirectory.boolValue {
                    guard let enumerator = FileManager.default.enumerator(
                        at: url,
                        includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey],
                        options: [],
                        errorHandler: { _, _ in false }
                    ) else { throw WQPatchError.invalidProject }

                    let directoryRelative = try WQPatchCodec.canonicalRelative(relative)
                    directories.append(WQPatchDirectory(id: UUID(), bundleID: bundle, relativePath: directoryRelative))
                    for case let item as URL in enumerator {
                        let values = try item.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey])
                        if values.isSymbolicLink == true {
                            if values.isDirectory == true { enumerator.skipDescendants() }
                            continue
                        }
                        if values.isDirectory == true {
                            let itemRelative = String(item.standardizedFileURL.path.dropFirst(root.count + 1))
                            let canonical = try WQPatchCodec.canonicalRelative(itemRelative)
                            directories.append(WQPatchDirectory(id: UUID(), bundleID: bundle, relativePath: canonical))
                        } else if values.isRegularFile == true {
                            let itemRelative = String(item.standardizedFileURL.path.dropFirst(root.count + 1))
                            let canonical = try WQPatchCodec.canonicalRelative(itemRelative)
                            let data = try Data(contentsOf: item, options: .mappedIfSafe)
                            rules.append(WQPatchRule(
                                id: UUID(),
                                bundleID: bundle,
                                relativePath: canonical,
                                replacementFilename: item.lastPathComponent,
                                replacementData: data
                            ))
                        }
                    }
                } else {
                    let canonical = try WQPatchCodec.canonicalRelative(relative)
                    let data = try Data(contentsOf: url, options: .mappedIfSafe)
                    rules.append(WQPatchRule(
                        id: UUID(),
                        bundleID: bundle,
                        relativePath: canonical,
                        replacementFilename: url.lastPathComponent,
                        replacementData: data
                    ))
                }
            }

            guard !rules.isEmpty || !directories.isEmpty else { throw WQPatchError.invalidProject }
            let now = Date()
            let project = WQPatchProject(
                id: UUID(),
                name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                author: "",
                isPrivate: !password.isEmpty,
                createdAt: now,
                updatedAt: now,
                bundleIdentifiers: [bundle],
                directories: directories,
                rules: rules
            )

            let documents = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let root = documents.appendingPathComponent("Patches", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            let safeName = project.name.isEmpty ? "Patch" : project.name
            let workspace = root.appendingPathComponent(safeName, isDirectory: true)
            if FileManager.default.fileExists(atPath: workspace.path) {
                try FileManager.default.removeItem(at: workspace)
            }
            let bundleRoot = workspace.appendingPathComponent(bundle, isDirectory: true)

            try FileManager.default.createDirectory(at: bundleRoot, withIntermediateDirectories: true)
            for directory in directories {
                let target = bundleRoot.appendingPathComponent(directory.relativePath, isDirectory: true)
                try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
            }
            for rule in rules {
                let target = bundleRoot.appendingPathComponent(rule.relativePath, isDirectory: false)
                try FileManager.default.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
                try rule.replacementData.write(to: target, options: .atomic)
            }

            let manifest = [
                "schemaVersion": 1,
                "projectID": project.id.uuidString,
                "displayName": project.name
            ] as [String : Any]
            guard (manifest as NSDictionary).write(
                to: workspace.appendingPathComponent(".3105-project.plist"),
                atomically: true
            ) else {
                throw WQPatchError.cannotCreate
            }

            let packageURL = root.appendingPathComponent(safeName + ".3105", isDirectory: false)
            let packageData = try WQPatchCodec.encode(project: project, password: password.isEmpty ? nil : password)
            try packageData.write(to: packageURL, options: .atomic)
            return packageURL.path
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 1,
                                     userInfo: [NSLocalizedDescriptionKey: caughtError.localizedDescription])
            return nil
        }
    }

    @objc(applyPatchWithPath:container:bundleID:password:error:)
    public static func applyPatch(path: String, container: String, bundleID: String,
                                        password: String,
                                        error: NSErrorPointer) -> Bool {
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe)
            let project = try WQPatchCodec.decode(data, password: password.isEmpty ? nil : password)
            let expectedBundle = try WQPatchCodec.canonicalBundle(bundleID)
            guard project.bundleIdentifiers.count == 1,
                  project.bundleIdentifiers[0] == expectedBundle else {
                throw WQPatchError.invalidBundle
            }

            let fm = FileManager.default
            let root = URL(fileURLWithPath: container, isDirectory: true).standardizedFileURL
            let documents = try fm.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let backupRoot = documents.appendingPathComponent("PatchBackups", isDirectory: true)
                .appendingPathComponent(project.id.uuidString, isDirectory: true)
            try fm.createDirectory(at: backupRoot, withIntermediateDirectories: true)

            var record: [[String: Any]] = []
            for rule in project.rules {
                let relative = try WQPatchCodec.canonicalRelative(rule.relativePath)
                let target = root.appendingPathComponent(relative, isDirectory: false).standardizedFileURL
                guard target.path.hasPrefix(root.path + "/") else { throw WQPatchError.unsafePath }
                try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)

                var existed = false
                if fm.fileExists(atPath: target.path) {
                    existed = true
                    let backup = backupRoot.appendingPathComponent(relative, isDirectory: false)
                    try fm.createDirectory(at: backup.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try fm.removeItem(at: backup)
                    try fm.copyItem(at: target, to: backup)
                }
                try rule.replacementData.write(to: target, options: .atomic)
                record.append(["relativePath": relative, "existed": existed])
            }
            guard (record as NSArray).write(
                to: backupRoot.appendingPathComponent("manifest.plist"),
                atomically: true
            ) else {
                throw WQPatchError.cannotCreate
            }
            return true
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 2,
                                     userInfo: [NSLocalizedDescriptionKey: caughtError.localizedDescription])
            return false
        }
    }

    @objc(restorePatchWithPath:container:password:error:)
    public static func restorePatch(path: String, container: String,
                                          password: String,
                                          error: NSErrorPointer) -> Bool {
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe)
            let project = try WQPatchCodec.decode(data, password: password.isEmpty ? nil : password)
            let fm = FileManager.default
            let root = URL(fileURLWithPath: container, isDirectory: true).standardizedFileURL
            let documents = try fm.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let backupRoot = documents.appendingPathComponent("PatchBackups", isDirectory: true)
                .appendingPathComponent(project.id.uuidString, isDirectory: true)
            guard let record = NSArray(contentsOf: backupRoot.appendingPathComponent("manifest.plist")) as? [[String: Any]] else {
                throw WQPatchError.invalidProject
            }
            for item in record {
                guard let relative = item["relativePath"] as? String,
                      let existed = item["existed"] as? Bool else { throw WQPatchError.invalidProject }
                let canonical = try WQPatchCodec.canonicalRelative(relative)
                let target = root.appendingPathComponent(canonical, isDirectory: false).standardizedFileURL
                guard target.path.hasPrefix(root.path + "/") else { throw WQPatchError.unsafePath }
                if existed {
                    let backup = backupRoot.appendingPathComponent(canonical, isDirectory: false)
                    guard fm.fileExists(atPath: backup.path) else { throw WQPatchError.invalidProject }
                    if fm.fileExists(atPath: target.path) {
                        try fm.removeItem(at: target)
                    }
                    try fm.copyItem(at: backup, to: target)
                } else if fm.fileExists(atPath: target.path) {
                    try fm.removeItem(at: target)
                }
            }
            try fm.removeItem(at: backupRoot)
            return true
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 3,
                                     userInfo: [NSLocalizedDescriptionKey: caughtError.localizedDescription])
            return false
        }
    }

    @objc public static func inspectPatch(path: String) -> [String: Any]? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe),
              let (packageID, schemaVersion) = try? WQPatchCodec.inspect(data) else { return nil }
        return ["packageID": packageID.uuidString, "schemaVersion": schemaVersion]
    }
}
