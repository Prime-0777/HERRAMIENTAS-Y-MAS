import CommonCrypto
import CryptoKit
import Darwin
import Foundation
import Security

enum WQPatchError: Error, LocalizedError {
    case invalidProject
    case invalidBundle
    case multipleBundlesUnsupported
    case unsafePath
    case symbolicLinkUnsupported
    case unsupportedFormat
    case unsupportedVersion
    case invalidPassword
    case privateWorkspaceUnavailable
    case duplicateTarget
    case duplicatePackage
    case projectAlreadyApplied
    case restoreRulesIndividually
    case targetModified
    case recoveryRequired
    case journalKeyMissing
    case journalKeyAccessDenied
    case journalKeychainFailure(OSStatus)
    case journalCorrupt
    case journalTooLarge
    case journalStructureInvalid
    case cannotCreate
    case applyFailed
    case restoreFailed

    var errorDescription: String? {
        switch self {
        case .invalidProject: return "The patch project is invalid."
        case .invalidBundle: return "The application bundle identifier is invalid."
        case .multipleBundlesUnsupported:
            return "This compatibility operation accepts one bundle; provide a container for every bundle in the patch."
        case .unsafePath: return "The patch contains an unsafe path."
        case .symbolicLinkUnsupported: return "Symbolic links are not supported."
        case .unsupportedFormat: return "The file is not a supported 3105 patch."
        case .unsupportedVersion: return "The patch uses an unsupported schema version."
        case .invalidPassword: return "The password is incorrect or the patch is corrupted."
        case .privateWorkspaceUnavailable: return "Private patch contents are available only in their local Workspace."
        case .duplicateTarget: return "The patch contains duplicate or conflicting targets."
        case .duplicatePackage: return "This patch package has already been imported."
        case .projectAlreadyApplied: return "This patch is already applied or needs recovery."
        case .restoreRulesIndividually: return "Restore each applied file from Patch Files."
        case .targetModified: return "A target file changed outside the patch operation."
        case .recoveryRequired: return "The operation failed and recovery data was preserved."
        case .journalKeyMissing:
            return "The journal integrity key is missing. Journal data was preserved; restore requires recovery."
        case .journalKeyAccessDenied:
            return "The journal integrity key is currently unavailable or access was denied. No recovery data was changed."
        case .journalKeychainFailure(let status):
            return "The journal integrity key could not be accessed in Keychain (status \(status)). No recovery data was changed."
        case .journalCorrupt: return "The transaction journal is corrupt or its integrity check failed."
        case .journalTooLarge: return "The transaction journal exceeds the supported size limit."
        case .journalStructureInvalid: return "The transaction journal contains too many or inconsistent entries."
        case .cannotCreate: return "The patch could not be created."
        case .applyFailed: return "The patch could not be applied safely."
        case .restoreFailed: return "The patch could not be restored safely."
        }
    }

}

protocol WQPatchJournalKeyStore {
    func readKey() throws -> Data
    func createKeyIfAbsent() throws -> Data
}

private struct KeychainWQPatchJournalKeyStore: WQPatchJournalKeyStore {
    private let service: String
    private let account = "v1"

    init(service: String) {
        self.service = service
    }

    func readKey() throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { throw Self.error(for: status) }
        guard let key = result as? Data, key.count == 32 else {
            throw WQPatchError.journalKeychainFailure(errSecDecode)
        }
        return key
    }

    func createKeyIfAbsent() throws -> Data {
        do {
            return try readKey()
        } catch let error as WQPatchError {
            guard case .journalKeyMissing = error else { throw error }
        }
        var key = Data(count: 32)
        let randomStatus = key.withUnsafeMutableBytes { bytes in
            guard let baseAddress = bytes.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, bytes.count, baseAddress)
        }
        guard randomStatus == errSecSuccess else { throw Self.error(for: randomStatus) }
        let item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
            kSecValueData as String: key
        ]
        let addStatus = SecItemAdd(item as CFDictionary, nil)
        if addStatus == errSecSuccess { return key }
        if addStatus == errSecDuplicateItem { return try readKey() }
        throw Self.error(for: addStatus)
    }

    private static func error(for status: OSStatus) -> WQPatchError {
        switch status {
        case errSecItemNotFound:
            return .journalKeyMissing
        case errSecInteractionNotAllowed, errSecAuthFailed, errSecUserCanceled:
            return .journalKeyAccessDenied
        default:
            return .journalKeychainFailure(status)
        }
    }
}

struct WQPatchRule: Codable, Hashable {
    let id: UUID
    let bundleID: String
    let relativePath: String
    let replacementFilename: String
    let replacementData: Data
}

struct WQPatchDirectory: Codable, Hashable {
    let id: UUID
    let bundleID: String
    let relativePath: String
}

private struct WQPatchDirectoryIdentity: Codable, Equatable, Hashable {
    let device: UInt64
    let inode: UInt64
}

struct WQPatchProject: Codable, Hashable {
    let id: UUID
    let name: String
    let author: String
    let isPrivate: Bool
    let createdAt: Date
    let updatedAt: Date
    let bundleIdentifiers: [String]
    let directories: [WQPatchDirectory]
    let rules: [WQPatchRule]

    var allBundleIdentifiers: [String] {
        var seen = Set<String>()
        return (bundleIdentifiers + directories.map(\.bundleID) + rules.map(\.bundleID))
            .filter { seen.insert($0).inserted }
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case author
        case isPrivate
        case createdAt
        case updatedAt
        case bundleIdentifiers
        case directories
        case rules
    }

    init(
        id: UUID,
        name: String,
        author: String,
        isPrivate: Bool,
        createdAt: Date,
        updatedAt: Date,
        bundleIdentifiers: [String],
        directories: [WQPatchDirectory],
        rules: [WQPatchRule]
    ) {
        self.id = id
        self.name = name
        self.author = author
        self.isPrivate = isPrivate
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.bundleIdentifiers = bundleIdentifiers
        self.directories = directories
        self.rules = rules
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        author = try container.decodeIfPresent(String.self, forKey: .author) ?? ""
        isPrivate = try container.decodeIfPresent(Bool.self, forKey: .isPrivate) ?? false
        createdAt = try container.decode(Date.self, forKey: .createdAt)
        updatedAt = try container.decode(Date.self, forKey: .updatedAt)
        bundleIdentifiers = try container.decodeIfPresent([String].self, forKey: .bundleIdentifiers) ?? []
        directories = try container.decodeIfPresent([WQPatchDirectory].self, forKey: .directories) ?? []
        rules = try container.decode([WQPatchRule].self, forKey: .rules)
    }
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

enum WQPatchCodec {
    static let magic = Data("3105PATCH\0".utf8)
    static let latestSchemaVersion = 3
    static let maximumPasswordBytes = 1_024
    static let maximumNameBytes = 120
    static let maximumAuthorBytes = 160
    static let minimumKDFIterations = 100_000
    static let maximumKDFIterations = 1_000_000
    static let defaultKDFIterations = 250_000

    static func canonicalBundle(_ value: String) throws -> String {
        let bundle = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard bundle.utf8.count <= 255,
              UUID(uuidString: bundle) == nil,
              !bundle.contains("/"),
              !bundle.contains("\\"),
              !bundle.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw WQPatchError.invalidBundle
        }
        let parts = bundle.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { throw WQPatchError.invalidBundle }
        for part in parts {
            let text = String(part)
            guard !text.isEmpty,
                  text.first != "-",
                  text.last != "-",
                  text.unicodeScalars.allSatisfy({ scalar in
                      let value = scalar.value
                      return (48...57).contains(value)
                          || (65...90).contains(value)
                          || (97...122).contains(value)
                          || value == 45
                  }) else {
                throw WQPatchError.invalidBundle
            }
        }
        return bundle
    }

    static func canonicalRelative(_ value: String) throws -> String {
        let path = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !path.isEmpty,
              path.utf8.count <= 4_096,
              !path.hasPrefix("/"),
              !path.contains("\\"),
              !path.contains("//"),
              !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw WQPatchError.unsafePath
        }
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            throw WQPatchError.unsafePath
        }
        return components.joined(separator: "/")
    }

    static func validate(_ project: WQPatchProject) throws {
        let name = project.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty,
              project.name.utf8.count <= maximumNameBytes,
              name != ".",
              name != "..",
              !name.contains("/"),
              !name.contains("\\"),
              !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              project.author.utf8.count <= maximumAuthorBytes,
              project.author == project.author.trimmingCharacters(in: .whitespacesAndNewlines),
              !project.author.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              !project.allBundleIdentifiers.isEmpty else {
            throw WQPatchError.invalidProject
        }

        var bundles = Set<String>()
        for supplied in project.bundleIdentifiers {
            guard try canonicalBundle(supplied) == supplied,
                  bundles.insert(supplied).inserted else {
                throw WQPatchError.invalidProject
            }
        }

        var ids = Set<UUID>()
        var directoryTargets = Set<String>()
        for directory in project.directories {
            guard try canonicalBundle(directory.bundleID) == directory.bundleID,
                  try canonicalRelative(directory.relativePath) == directory.relativePath,
                  (bundles.isEmpty || bundles.contains(directory.bundleID)),
                  ids.insert(directory.id).inserted,
                  directoryTargets.insert(targetKey(directory.bundleID, directory.relativePath)).inserted else {
                throw WQPatchError.invalidProject
            }
        }

        var ruleIDs = Set<UUID>()
        var ruleTargets = Set<String>()
        for rule in project.rules {
            guard try canonicalBundle(rule.bundleID) == rule.bundleID,
                  try canonicalRelative(rule.relativePath) == rule.relativePath,
                  (bundles.isEmpty || bundles.contains(rule.bundleID)),
                  ruleIDs.insert(rule.id).inserted,
                  !rule.replacementFilename.isEmpty,
                  rule.replacementFilename != ".",
                  rule.replacementFilename != "..",
                  rule.replacementFilename == rule.replacementFilename.trimmingCharacters(in: .whitespacesAndNewlines),
                  rule.replacementFilename.utf8.count <= 255,
                  !rule.replacementFilename.contains("/"),
                  !rule.replacementFilename.contains("\\"),
                  !rule.replacementFilename.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
                throw WQPatchError.invalidProject
            }
            let key = targetKey(rule.bundleID, rule.relativePath)
            guard ruleTargets.insert(key).inserted,
                  !directoryTargets.contains(key) else {
                throw WQPatchError.duplicateTarget
            }
            let normalizedRulePath = collisionPath(rule.relativePath)
            for directory in project.directories where directory.bundleID == rule.bundleID {
                let normalizedDirectoryPath = collisionPath(directory.relativePath)
                if normalizedRulePath == normalizedDirectoryPath
                    || normalizedDirectoryPath.hasPrefix(normalizedRulePath + "/") {
                    throw WQPatchError.duplicateTarget
                }
            }
        }

        let rules = project.rules.map { ($0.bundleID, $0.relativePath) }
        for (index, item) in rules.enumerated() {
            for other in rules.dropFirst(index + 1) where item.0 == other.0 {
                let first = collisionPath(item.1)
                let second = collisionPath(other.1)
                if first.hasPrefix(second + "/") || second.hasPrefix(first + "/") {
                    throw WQPatchError.duplicateTarget
                }
            }
        }
    }

    static func encode(
        project: WQPatchProject,
        password: String?,
        schemaVersion: Int = latestSchemaVersion,
        kdfIterations: Int = defaultKDFIterations
    ) throws -> Data {
        try validate(project)
        guard (1...latestSchemaVersion).contains(schemaVersion) else {
            throw WQPatchError.unsupportedVersion
        }
        let protected = !(password ?? "").isEmpty
        guard !project.isPrivate || (protected && schemaVersion >= 3) else {
            throw WQPatchError.invalidPassword
        }

        let contentKey = try randomData(count: 32)
        let digests = Dictionary(uniqueKeysWithValues: project.rules.map {
            ($0.id.uuidString, digest($0.replacementData))
        })
        let payload = WQPatchPayload(project: project, replacementDigests: digests)
        let payloadEncoder = PropertyListEncoder()
        payloadEncoder.outputFormat = .binary
        let payloadData = try payloadEncoder.encode(payload)
        let encryptedPayload = try seal(
            payloadData,
            key: contentKey,
            aad: payloadAAD(project.id, version: schemaVersion)
        )

        let salt: Data?
        let iterations: Int?
        let wrappedKey: Data?
        let publicKey: Data?
        if protected, let password {
            guard password.utf8.count <= maximumPasswordBytes,
                  (minimumKDFIterations...maximumKDFIterations).contains(kdfIterations) else {
                throw WQPatchError.invalidPassword
            }
            let actualSalt = try randomData(count: 16)
            let wrappingKey = try deriveKey(password: password, salt: actualSalt, iterations: kdfIterations)
            salt = actualSalt
            iterations = kdfIterations
            wrappedKey = try seal(
                contentKey,
                key: wrappingKey,
                aad: keyAAD(project.id, version: schemaVersion)
            )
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
            keyFingerprint: digest(contentKey),
            encryptedPayload: encryptedPayload
        )
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        var data = magic
        data.append(try encoder.encode(envelope))
        return data
    }

    static func inspect(_ data: Data) throws -> (packageID: UUID, schemaVersion: Int, isPasswordProtected: Bool) {
        let envelope = try parse(data)
        return (envelope.packageID, envelope.schemaVersion, envelope.isPasswordProtected)
    }

    static func validateImportExtension(_ data: Data, sourceExtension: String) throws {
        let fileExtension = sourceExtension.lowercased()
        guard fileExtension == "3105" || fileExtension == "3105pass" else {
            throw WQPatchError.unsupportedFormat
        }
        let summary = try inspect(data)
        if fileExtension == "3105pass" && !summary.isPasswordProtected {
            throw WQPatchError.unsupportedFormat
        }
    }

    static func decode(_ data: Data, password: String? = nil) throws -> WQPatchProject {
        let envelope = try parse(data)
        let contentKey: Data
        if envelope.isPasswordProtected {
            guard let password,
                  !password.isEmpty,
                  password.utf8.count <= maximumPasswordBytes,
                  let salt = envelope.kdfSalt,
                  let iterations = envelope.kdfIterations,
                  let wrappedKey = envelope.wrappedContentKey else {
                throw WQPatchError.invalidPassword
            }
            let wrappingKey = try deriveKey(password: password, salt: salt, iterations: iterations)
            contentKey = try open(
                wrappedKey,
                key: wrappingKey,
                aad: keyAAD(
                    envelope.packageID,
                    version: envelope.keyAADVersion ?? envelope.schemaVersion
                )
            )
        } else {
            guard let key = envelope.publicContentKey else { throw WQPatchError.invalidPassword }
            contentKey = key
        }

        guard contentKey.count == 32,
              digest(contentKey) == envelope.keyFingerprint else {
            throw WQPatchError.invalidPassword
        }
        let payloadData = try open(
            envelope.encryptedPayload,
            key: contentKey,
            aad: payloadAAD(envelope.packageID, version: envelope.schemaVersion)
        )
        let payload = try PropertyListDecoder().decode(WQPatchPayload.self, from: payloadData)
        guard payload.project.id == envelope.packageID,
              payload.replacementDigests.count == payload.project.rules.count else {
            throw WQPatchError.invalidPassword
        }
        try validate(payload.project)
        if payload.project.isPrivate {
            guard envelope.schemaVersion >= 3,
                  envelope.isPasswordProtected,
                  envelope.wrappedContentKey != nil,
                  envelope.publicContentKey == nil else {
                throw WQPatchError.invalidPassword
            }
        }
        for rule in payload.project.rules {
            guard payload.replacementDigests[rule.id.uuidString] == digest(rule.replacementData) else {
                throw WQPatchError.invalidPassword
            }
        }
        return payload.project
    }

    static func digest(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    private static func parse(_ data: Data) throws -> WQPatchEnvelope {
        guard data.count > magic.count, data.prefix(magic.count) == magic else {
            throw WQPatchError.unsupportedFormat
        }
        let envelope: WQPatchEnvelope
        do {
            envelope = try PropertyListDecoder().decode(
                WQPatchEnvelope.self,
                from: Data(data.dropFirst(magic.count))
            )
        } catch {
            throw WQPatchError.invalidPassword
        }
        guard (1...latestSchemaVersion).contains(envelope.schemaVersion) else {
            throw WQPatchError.unsupportedVersion
        }
        guard envelope.keyFingerprint.count == 32,
              envelope.encryptedPayload.count >= 28 else {
            throw WQPatchError.invalidPassword
        }
        if envelope.isPasswordProtected {
            guard envelope.publicContentKey == nil,
                  (1...latestSchemaVersion).contains(envelope.keyAADVersion ?? envelope.schemaVersion),
                  envelope.kdfSalt?.count == 16,
                  let iterations = envelope.kdfIterations,
                  (minimumKDFIterations...maximumKDFIterations).contains(iterations),
                  let wrapped = envelope.wrappedContentKey,
                  wrapped.count >= 28 else {
                throw WQPatchError.invalidPassword
            }
        } else {
            guard envelope.kdfSalt == nil,
                  envelope.kdfIterations == nil,
                  envelope.wrappedContentKey == nil,
                  envelope.publicContentKey?.count == 32 else {
                throw WQPatchError.invalidPassword
            }
        }
        return envelope
    }

    private static func randomData(count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { bytes -> OSStatus in
            guard let base = bytes.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else { throw WQPatchError.cannotCreate }
        return data
    }

    private static func seal(_ plaintext: Data, key: Data, aad: Data) throws -> Data {
        guard let combined = try AES.GCM.seal(
            plaintext,
            using: SymmetricKey(data: key),
            authenticating: aad
        ).combined else {
            throw WQPatchError.cannotCreate
        }
        return combined
    }

    private static func open(_ ciphertext: Data, key: Data, aad: Data) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }

    private static func deriveKey(password: String, salt: Data, iterations: Int) throws -> Data {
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

    private static func keyAAD(_ packageID: UUID, version: Int) -> Data {
        Data("3105PATCH/v\(version)/key/\(packageID.uuidString)".utf8)
    }

    private static func payloadAAD(_ packageID: UUID, version: Int) -> Data {
        Data("3105PATCH/v\(version)/payload/\(packageID.uuidString)".utf8)
    }

    private static func targetKey(_ bundleID: String, _ path: String) -> String {
        bundleID + "\0" + collisionPath(path)
    }

    fileprivate static func collisionPath(_ path: String) -> String {
        path.precomposedStringWithCanonicalMapping.lowercased(with: Locale(identifier: "en_US_POSIX"))
    }
}

enum WQPatchPackageStore {
    static func createPackage(
        for project: WQPatchProject,
        password: String?,
        in root: URL,
        fileManager: FileManager = .default
    ) throws -> URL {
        try WQPatchCodec.validate(project)
        let data = try WQPatchCodec.encode(
            project: project,
            password: password?.isEmpty == true ? nil : password
        )
        try fileManager.createDirectory(at: root, withIntermediateDirectories: true)
        try SecurePatchFileSystem.validateDirectory(root)
        let packageExists = try containsPackage(withID: project.id, in: root, fileManager: fileManager)
        guard !packageExists else {
            throw WQPatchError.duplicatePackage
        }

        let summary = try WQPatchCodec.inspect(data)
        let extensionName = summary.isPasswordProtected ? "3105pass" : "3105"
        let base = safeFilename(project.name)
        let staging = root.appendingPathComponent(".patch-\(UUID().uuidString).tmp")
        var workspaceURL: URL?
        do {
            try data.write(to: staging, options: [.atomic, .completeFileProtection])
            workspaceURL = try WQPatchWorkspaceStore.create(for: project, patchesRoot: root)
            var destination: URL
            var suffix = 1
            repeat {
                let filename = suffix == 1 ? base : "\(base)-\(suffix)"
                destination = root.appendingPathComponent(filename).appendingPathExtension(extensionName)
                suffix += 1
            } while fileManager.fileExists(atPath: destination.path)
            try fileManager.moveItem(at: staging, to: destination)
            return destination
        } catch {
            try? fileManager.removeItem(at: staging)
            if let workspaceURL {
                try? fileManager.removeItem(at: workspaceURL)
            }
            throw error
        }
    }

    static func importPackage(
        from sourceURL: URL,
        password: String?,
        into root: URL,
        fileManager: FileManager = .default
    ) throws -> URL {
        let values = try sourceURL.resourceValues(
            forKeys: [.isRegularFileKey, .isSymbolicLinkKey]
        )
        guard values.isRegularFile == true, values.isSymbolicLink != true else {
            throw WQPatchError.unsupportedFormat
        }
        let data = try Data(contentsOf: sourceURL, options: .mappedIfSafe)
        try WQPatchCodec.validateImportExtension(data, sourceExtension: sourceURL.pathExtension)
        let project = try WQPatchCodec.decode(data, password: password)
        try fileManager.createDirectory(at: root, withIntermediateDirectories: true)
        try SecurePatchFileSystem.validateDirectory(root)
        let alreadyImported = try containsPackage(withID: project.id, in: root, fileManager: fileManager)
        guard !alreadyImported else {
            throw WQPatchError.duplicatePackage
        }
        let base = safeFilename(project.name)
        var suffix = 1
        let summary = try WQPatchCodec.inspect(data)
        let destinationExtension = summary.isPasswordProtected ? "3105pass" : "3105"
        while true {
            let filename = suffix == 1
                ? "\(base).\(destinationExtension)"
                : "\(base)-\(suffix).\(destinationExtension)"
            if try SecurePatchFileSystem.createSupportFileIfAbsent(
                data,
                name: filename,
                directory: root,
                mode: 0o600
            ) {
                return root.appendingPathComponent(filename)
            }
            suffix += 1
        }
    }

    static func exportPackage(
        at sourceURL: URL,
        password: String?,
        to destinationURL: URL
    ) throws {
        let data = try Data(contentsOf: sourceURL, options: .mappedIfSafe)
        _ = try WQPatchCodec.decode(data, password: password)
        try data.write(to: destinationURL, options: [.atomic, .completeFileProtection])
    }

    static func containsPackage(
        withID packageID: UUID,
        in root: URL,
        fileManager: FileManager = .default
    ) throws -> Bool {
        try SecurePatchFileSystem.validateDirectory(root)
        let files = try fileManager.contentsOfDirectory(
            at: root,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
            options: [.skipsHiddenFiles]
        )
        for file in files where ["3105", "3105pass"].contains(file.pathExtension.lowercased()) {
            let values = try file.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true else {
                throw WQPatchError.unsupportedFormat
            }
            let summary = try WQPatchCodec.inspect(Data(contentsOf: file, options: .mappedIfSafe))
            if summary.packageID == packageID { return true }
        }
        return false
    }

    static func safeFilename(_ value: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: " ._-"))
        let mapped = String(value.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" })
            .trimmingCharacters(in: CharacterSet(charactersIn: " ."))
        return mapped.isEmpty ? "Patch" : String(mapped.prefix(120))
    }
}

enum WQPatchWorkspaceStore {
    private struct Manifest: Codable {
        let schemaVersion: Int
        let projectID: UUID
        let displayName: String
        var fileDigests: [String: Data]?
    }

    private static let manifestName = ".3105-project.plist"
    private static let manifestVersion = 1

    static func create(
        for project: WQPatchProject,
        patchesRoot: URL,
        fileManager: FileManager = .default
    ) throws -> URL? {
        try WQPatchCodec.validate(project)
        try fileManager.createDirectory(at: patchesRoot, withIntermediateDirectories: true)
        try SecurePatchFileSystem.validateDirectory(patchesRoot)
        guard try workspaceURL(projectID: project.id, in: patchesRoot, fileManager: fileManager) == nil else {
            throw WQPatchError.duplicatePackage
        }

        let baseName = WQPatchPackageStore.safeFilename(project.name)
        let destination = patchesRoot.appendingPathComponent(
            "\(baseName)-\(project.id.uuidString)",
            isDirectory: true
        )
        let staging = patchesRoot.appendingPathComponent(
            ".workspace-\(UUID().uuidString)",
            isDirectory: true
        )
        do {
            try fileManager.createDirectory(at: staging, withIntermediateDirectories: false)
            for bundleID in project.allBundleIdentifiers {
                let canonical = try WQPatchCodec.canonicalBundle(bundleID)
                guard canonical == bundleID else { throw WQPatchError.invalidProject }
                try fileManager.createDirectory(
                    at: staging.appendingPathComponent(bundleID, isDirectory: true),
                    withIntermediateDirectories: false
                )
            }
            for directory in project.directories {
                let target = try targetURL(
                    bundleID: directory.bundleID,
                    relativePath: directory.relativePath,
                    workspaceRoot: staging,
                    isDirectory: true
                )
                try fileManager.createDirectory(at: target, withIntermediateDirectories: true)
            }
            for rule in project.rules {
                let target = try targetURL(
                    bundleID: rule.bundleID,
                    relativePath: rule.relativePath,
                    workspaceRoot: staging,
                    isDirectory: false
                )
                try fileManager.createDirectory(
                    at: target.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try rule.replacementData.write(
                    to: target,
                    options: [.atomic, .completeFileProtection]
                )
            }
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            try encoder.encode(Manifest(
                schemaVersion: manifestVersion,
                projectID: project.id,
                displayName: project.name,
                fileDigests: Dictionary(uniqueKeysWithValues: project.rules.map {
                    (digestKey(bundleID: $0.bundleID, path: $0.relativePath),
                     WQPatchCodec.digest($0.replacementData))
                })
            )).write(
                to: staging.appendingPathComponent(manifestName),
                options: [.atomic, .completeFileProtection]
            )
            try fileManager.moveItem(at: staging, to: destination)
            return destination
        } catch {
            try? fileManager.removeItem(at: staging)
            throw error
        }
    }

    static func workspaceURL(
        projectID: UUID,
        in patchesRoot: URL,
        fileManager: FileManager = .default
    ) throws -> URL? {
        let entries = try fileManager.contentsOfDirectory(
            at: patchesRoot,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
            options: []
        )
        for entry in entries {
            let hasMatchingSuffix = entry.lastPathComponent.hasSuffix("-\(projectID.uuidString)")
            let values = try entry.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            if values.isSymbolicLink == true {
                if hasMatchingSuffix { throw WQPatchError.symbolicLinkUnsupported }
                continue
            }
            guard values.isDirectory == true else { continue }
            guard let snapshot = try SecurePatchFileSystem.readFile(
                relativePath: manifestName,
                root: entry,
                allowMissing: true
            ) else {
                if hasMatchingSuffix { throw WQPatchError.invalidProject }
                continue
            }
            guard let manifest = try? PropertyListDecoder().decode(Manifest.self, from: snapshot.data),
                  manifest.schemaVersion == manifestVersion else {
                if hasMatchingSuffix { throw WQPatchError.invalidProject }
                continue
            }
            if manifest.projectID != projectID {
                if hasMatchingSuffix { throw WQPatchError.invalidProject }
                continue
            }
            return entry
        }
        return nil
    }

    static func snapshot(
        baseProject: WQPatchProject,
        workspaceURL: URL,
        fileManager: FileManager = .default
    ) throws -> WQPatchProject {
        try SecurePatchFileSystem.validateDirectory(workspaceURL)
        guard let manifestSnapshot = try SecurePatchFileSystem.readFile(
            relativePath: manifestName,
            root: workspaceURL,
            allowMissing: false
        ) else { throw WQPatchError.invalidProject }
        let manifest = try PropertyListDecoder().decode(Manifest.self, from: manifestSnapshot.data)
        guard manifest.schemaVersion == manifestVersion,
              manifest.projectID == baseProject.id,
              !manifest.displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw WQPatchError.invalidProject
        }

        let oldRules = Dictionary(uniqueKeysWithValues: baseProject.rules.map {
            ("\($0.bundleID)\0\($0.relativePath)", $0.id)
        })
        let oldDirectories = Dictionary(uniqueKeysWithValues: baseProject.directories.map {
            ("\($0.bundleID)\0\($0.relativePath)", $0.id)
        })
        let entries = try fileManager.contentsOfDirectory(
            at: workspaceURL,
            includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey],
            options: []
        ).filter { $0.lastPathComponent != manifestName }

        var bundles: [String] = []
        var directories: [WQPatchDirectory] = []
        var rules: [WQPatchRule] = []
        for bundleRoot in entries.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            let rootValues = try bundleRoot.resourceValues(
                forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]
            )
            guard rootValues.isDirectory == true,
                  rootValues.isSymbolicLink != true,
                  let bundleID = try? WQPatchCodec.canonicalBundle(bundleRoot.lastPathComponent),
                  bundleID == bundleRoot.lastPathComponent else {
                throw WQPatchError.invalidProject
            }
            try SecurePatchFileSystem.validateDirectory(bundleRoot)
            bundles.append(bundleID)

            var enumerationFailed = false
            guard let enumerator = fileManager.enumerator(
                at: bundleRoot,
                includingPropertiesForKeys: [
                    .isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey
                ],
                options: [],
                errorHandler: { _, _ in
                    enumerationFailed = true
                    return false
                }
            ) else {
                throw WQPatchError.invalidProject
            }
            while let item = enumerator.nextObject() as? URL {
                let values = try item.resourceValues(
                    forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]
                )
                if values.isSymbolicLink == true {
                    if values.isDirectory == true { enumerator.skipDescendants() }
                    throw WQPatchError.symbolicLinkUnsupported
                }
                let relative = try relativePath(of: item, below: bundleRoot)
                let key = "\(bundleID)\0\(relative)"
                if values.isDirectory == true {
                    directories.append(WQPatchDirectory(
                        id: oldDirectories[key] ?? UUID(),
                        bundleID: bundleID,
                        relativePath: relative
                    ))
                } else if values.isRegularFile == true {
                    guard let snapshot = try SecurePatchFileSystem.readFile(
                        relativePath: relative,
                        root: bundleRoot,
                        allowMissing: false
                    ) else {
                        throw WQPatchError.invalidProject
                    }
                    rules.append(WQPatchRule(
                        id: oldRules[key] ?? UUID(),
                        bundleID: bundleID,
                        relativePath: relative,
                        replacementFilename: item.lastPathComponent,
                        replacementData: snapshot.data
                    ))
                } else {
                    throw WQPatchError.invalidProject
                }
            }
            guard !enumerationFailed else { throw WQPatchError.invalidProject }
        }

        let project = WQPatchProject(
            id: baseProject.id,
            name: manifest.displayName,
            author: baseProject.author,
            isPrivate: baseProject.isPrivate,
            createdAt: baseProject.createdAt,
            updatedAt: Date(),
            bundleIdentifiers: bundles,
            directories: directories.sorted {
                "\($0.bundleID)\0\($0.relativePath)" < "\($1.bundleID)\0\($1.relativePath)"
            },
            rules: rules.sorted {
                "\($0.bundleID)\0\($0.relativePath)" < "\($1.bundleID)\0\($1.relativePath)"
            }
        )
        try WQPatchCodec.validate(project)
        var synchronizedManifest = manifest
        synchronizedManifest.fileDigests = Dictionary(uniqueKeysWithValues: rules.map {
            (digestKey(bundleID: $0.bundleID, path: $0.relativePath),
             WQPatchCodec.digest($0.replacementData))
        })
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        try encoder.encode(synchronizedManifest).write(
            to: workspaceURL.appendingPathComponent(manifestName),
            options: [.atomic, .completeFileProtection]
        )
        return project
    }

    private static func digestKey(bundleID: String, path: String) -> String {
        "\(bundleID)/\(path)"
    }

    private static func targetURL(
        bundleID: String,
        relativePath: String,
        workspaceRoot: URL,
        isDirectory: Bool
    ) throws -> URL {
        let bundle = try WQPatchCodec.canonicalBundle(bundleID)
        let path = try WQPatchCodec.canonicalRelative(relativePath)
        let bundleRoot = workspaceRoot.appendingPathComponent(bundle, isDirectory: true)
        let target = path.split(separator: "/").reduce(bundleRoot) { parent, component in
            parent.appendingPathComponent(String(component), isDirectory: isDirectory)
        }.standardizedFileURL
        let rootComponents = bundleRoot.standardizedFileURL.pathComponents
        guard target.pathComponents.count > rootComponents.count,
              Array(target.pathComponents.prefix(rootComponents.count)) == rootComponents else {
            throw WQPatchError.unsafePath
        }
        return target
    }

    private static func relativePath(of item: URL, below root: URL) throws -> String {
        let rootComponents = root.standardizedFileURL.pathComponents
        let itemComponents = item.standardizedFileURL.pathComponents
        guard itemComponents.count > rootComponents.count,
              Array(itemComponents.prefix(rootComponents.count)) == rootComponents else {
            throw WQPatchError.unsafePath
        }
        return try WQPatchCodec.canonicalRelative(
            itemComponents.dropFirst(rootComponents.count).joined(separator: "/")
        )
    }
}

struct WQPatchTransactionReceipt {
    let transactionID: UUID
    let projectID: UUID
    let journalURL: URL
}

struct WQPatchRuleTransactionDetails {
    let receipt: WQPatchTransactionReceipt
    let bundleID: String
    let relativePath: String
    let status: String
}

enum WQPatchInstallationState: String {
    case installed
    case notInstalled = "not_installed"
    case partiallyApplied = "partially_applied"
    case modified
    case recoveryRequired = "recovery_required"
}

enum WQPatchTransaction {
    private struct DirectoryRemovalFailure: Error {}

    private static func restoreTrace(_ message: @autoclosure () -> String) {
#if WQPATCH_TESTING
        FileHandle.standardError.write(Data("RESTORE TRACE: \(message())\n".utf8))
#endif
    }

    private static func restoreTraceStep<T>(
        _ name: String,
        enabled: Bool = true,
        includeErrorDetails: Bool = true,
        operation: () throws -> T
    ) throws -> T {
#if WQPATCH_TESTING
        guard enabled else { return try operation() }
        restoreTrace("STEP START: \(name)")
        do {
            let result = try operation()
            restoreTrace("STEP PASS: \(name)")
            return result
        } catch {
            if includeErrorDetails {
                restoreTrace("STEP FAIL: \(name): \(String(reflecting: error))")
            } else {
                restoreTrace("STEP FAIL: \(name)")
            }
            throw error
        }
#else
        return try operation()
#endif
    }

    private static func restoreTraceError(_ label: String, error: Error) {
#if WQPATCH_TESTING
        restoreTrace(
            "\(label): type=\(String(reflecting: type(of: error))) " +
                "description=\(String(describing: error))"
        )
#endif
    }

    private static func identityDescription(_ identity: WQPatchDirectoryIdentity?) -> String {
        guard let identity else { return "nil" }
        return "\(identity.device):\(identity.inode)"
    }

    private static func traceFilesystemIdentity(at url: URL, label: String) {
#if WQPATCH_TESTING
        var info = stat()
        let result = url.path.withCString { lstat($0, &info) }
        guard result == 0 else {
            restoreTrace("FILESYSTEM IDENTITY: \(label) path=\(url.path) unavailable errno=\(errno)")
            return
        }
        restoreTrace(
            "FILESYSTEM IDENTITY: \(label) path=\(url.path) " +
                "device=\(info.st_dev) inode=\(info.st_ino) mode=\(info.st_mode) size=\(info.st_size)"
        )
#endif
    }

    private enum Status: String, Codable {
        case prepared
        case applying
        case applied
        case restoring
        case restored
        case rolledBack
    }

    private struct Record: Codable {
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

    private struct TargetPath: Codable, Hashable {
        let bundleID: String
        let relativePath: String
    }

    private struct DirectoryPlanEntry: Codable, Equatable {
        let bundleID: String
        let relativePath: String
        let preexistingIdentity: WQPatchDirectoryIdentity?
    }

    private struct CreatedDirectory: Codable, Equatable {
        let bundleID: String
        let relativePath: String
        let identity: WQPatchDirectoryIdentity
    }

    private struct Journal: Codable {
        let schemaVersion: Int
        let transactionID: UUID
        let projectID: UUID
        let sourceRuleID: UUID?
        let bundleID: String
        let containerFingerprint: Data
        let createdAt: Date
        var status: Status
        var records: [Record]
        let createdDirectories: [String]
        var recoveryDirectoryName: String?
        var restoreAttempts: [RestoreAttempt]? = nil
        let bundleIdentifiers: [String]?
        let containerFingerprints: [String: Data]?
        var createdDirectoryTargets: [TargetPath]?
        let declaredDirectoryTargets: [TargetPath]?
        var directoryPlan: [DirectoryPlanEntry]?
        var createdDirectoryIdentities: [CreatedDirectory]?
        var integrityTag: Data?
        var pendingDirectoryTarget: TargetPath?
    }

    private struct RestoreAttempt: Codable {
        let attemptedAt: Date
        let result: String
    }

    private static let journalName = "journal.plist"
    private static let minimumJournalSchemaVersion = 1
    private static let schemaVersion = 5
    private static let maximumJournalBytes = 32 * 1_024 * 1_024
    private static let maximumJournalEntries = 65_536
    private static let journalIntegrityService = "WQFiles.WQPatch.JournalIntegrity"
    private static let journalIntegrityAccount = "v1"

#if WQPATCH_TESTING
    private static var testJournalIntegrityKey: Data?
    private static var testJournalKeyStore: WQPatchJournalKeyStore?

    static func setTestJournalIntegrityKey(_ key: Data?) {
        testJournalIntegrityKey = key
    }

    static func setTestJournalKeyStore(_ keyStore: WQPatchJournalKeyStore?) {
        testJournalKeyStore = keyStore
    }
#endif

    static func apply(
        project: WQPatchProject,
        containerRoot: URL,
        backupRoot: URL,
        sourceRuleID: UUID? = nil,
        beforeWrite: ((Int) throws -> Void)? = nil,
        beforeDirectoryCreate: ((Int) throws -> Void)? = nil,
        afterDirectoryMkdir: ((Int) throws -> Void)? = nil,
        afterDirectoryCreate: ((Int) throws -> Void)? = nil,
        beforeJournalWrite: ((String) throws -> Void)? = nil,
        afterJournalWrite: ((String) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws -> WQPatchTransactionReceipt {
        guard project.allBundleIdentifiers.count == 1,
              let bundleID = project.allBundleIdentifiers.first else {
            throw WQPatchError.multipleBundlesUnsupported
        }
        return try apply(
            project: project,
            containerRoots: [bundleID: containerRoot],
            backupRoot: backupRoot,
            sourceRuleID: sourceRuleID,
            beforeWrite: beforeWrite,
            beforeDirectoryCreate: beforeDirectoryCreate,
            afterDirectoryMkdir: afterDirectoryMkdir,
            afterDirectoryCreate: afterDirectoryCreate,
            beforeJournalWrite: beforeJournalWrite,
            afterJournalWrite: afterJournalWrite,
            fileManager: fileManager
        )
    }

    static func apply(
        project: WQPatchProject,
        containerRoots: [String: URL],
        backupRoot: URL,
        sourceRuleID: UUID? = nil,
        beforeWrite: ((Int) throws -> Void)? = nil,
        beforeDirectoryCreate: ((Int) throws -> Void)? = nil,
        afterDirectoryMkdir: ((Int) throws -> Void)? = nil,
        afterDirectoryCreate: ((Int) throws -> Void)? = nil,
        beforeJournalWrite: ((String) throws -> Void)? = nil,
        afterJournalWrite: ((String) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws -> WQPatchTransactionReceipt {
        guard !project.rules.isEmpty || !project.directories.isEmpty else {
            throw WQPatchError.invalidProject
        }
        try WQPatchCodec.validate(project)
        if let sourceRuleID {
            guard project.rules.count == 1,
                  project.rules.first?.id == sourceRuleID,
                  project.directories.isEmpty else {
                throw WQPatchError.invalidProject
            }
        }
        try fileManager.createDirectory(at: backupRoot, withIntermediateDirectories: true)
        return try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
            try applyLocked(
                project: project,
                containerRoots: containerRoots,
                backupRoot: backupRoot,
                sourceRuleID: sourceRuleID,
                beforeWrite: beforeWrite,
                beforeDirectoryCreate: beforeDirectoryCreate,
                afterDirectoryMkdir: afterDirectoryMkdir,
                afterDirectoryCreate: afterDirectoryCreate,
                beforeJournalWrite: beforeJournalWrite,
                afterJournalWrite: afterJournalWrite,
                fileManager: fileManager
            )
        }
    }

    static func applyRule(
        project: WQPatchProject,
        ruleID: UUID,
        containerRoot: URL,
        backupRoot: URL,
        beforeWrite: ((Int) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws -> WQPatchTransactionReceipt {
        guard let rule = project.rules.first(where: { $0.id == ruleID }) else {
            throw WQPatchError.invalidProject
        }
        let scopedProject = WQPatchProject(
            id: project.id,
            name: project.name,
            author: project.author,
            isPrivate: project.isPrivate,
            createdAt: project.createdAt,
            updatedAt: project.updatedAt,
            bundleIdentifiers: [rule.bundleID],
            directories: [],
            rules: [rule]
        )
        return try apply(
            project: scopedProject,
            containerRoot: containerRoot,
            backupRoot: backupRoot,
            sourceRuleID: rule.id,
            beforeWrite: beforeWrite,
            fileManager: fileManager
        )
    }

    static func restoreRule(
        project: WQPatchProject,
        ruleID: UUID,
        containerRoot: URL,
        backupRoot: URL,
        beforeWrite: ((Int) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws {
        guard let rule = project.rules.first(where: { $0.id == ruleID }) else {
            throw WQPatchError.restoreFailed
        }
        try restoreRule(
            projectID: project.id,
            ruleID: rule.id,
            bundleID: rule.bundleID,
            relativePath: rule.relativePath,
            containerRoot: containerRoot,
            backupRoot: backupRoot,
            beforeWrite: beforeWrite,
            fileManager: fileManager
        )
    }

    static func restoreRule(
        projectID: UUID,
        ruleID: UUID,
        bundleID: String,
        relativePath: String,
        containerRoot: URL,
        backupRoot: URL,
        beforeWrite: ((Int) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws {
        guard let details = try activeRuleDetails(
            projectID: projectID,
            ruleID: ruleID,
            backupRoot: backupRoot,
            fileManager: fileManager
        ), details.bundleID == bundleID,
           details.relativePath == relativePath else {
            throw WQPatchError.restoreFailed
        }
        try restore(
            projectID: projectID,
            sourceRuleID: ruleID,
            containerRoots: [bundleID: containerRoot],
            backupRoot: backupRoot,
            beforeWrite: beforeWrite,
            fileManager: fileManager
        )
    }

    private static func applyLocked(
        project: WQPatchProject,
        containerRoots suppliedRoots: [String: URL],
        backupRoot: URL,
        sourceRuleID: UUID?,
        beforeWrite: ((Int) throws -> Void)?,
        beforeDirectoryCreate: ((Int) throws -> Void)?,
        afterDirectoryMkdir: ((Int) throws -> Void)?,
        afterDirectoryCreate: ((Int) throws -> Void)?,
        beforeJournalWrite: ((String) throws -> Void)?,
        afterJournalWrite: ((String) throws -> Void)?,
        fileManager: FileManager
    ) throws -> WQPatchTransactionReceipt {
        let bundleIDs = project.allBundleIdentifiers
        let roots = try canonicalRoots(suppliedRoots, for: bundleIDs)
        guard let primaryBundleID = bundleIDs.first,
              let primaryRoot = roots[primaryBundleID] else {
            throw WQPatchError.invalidBundle
        }
        if sourceRuleID != nil,
           let rule = project.rules.first,
           let current = try SecurePatchFileSystem.readFile(
                relativePath: rule.relativePath,
                root: primaryRoot,
                allowMissing: true
           ),
           WQPatchCodec.digest(current.data) == WQPatchCodec.digest(rule.replacementData) {
            throw WQPatchError.projectAlreadyApplied
        }
        try ensureNoActiveTransaction(
            project: project,
            sourceRuleID: sourceRuleID,
            backupRoot: backupRoot,
            fileManager: fileManager
        )
        try ensureJournalIntegrityKeyExists()
        let directoryTargets = try requiredDirectories(for: project)
        let declaredDirectoryTargets = project.directories.map {
            TargetPath(bundleID: $0.bundleID, relativePath: $0.relativePath)
        }.sorted(by: targetPathSort)
        let directoryPlan = try directoryTargets.map { target -> DirectoryPlanEntry in
            guard let root = roots[target.bundleID] else { throw WQPatchError.invalidBundle }
            return DirectoryPlanEntry(
                bundleID: target.bundleID,
                relativePath: target.relativePath,
                preexistingIdentity: try SecurePatchFileSystem.directoryIdentity(
                    relativePath: target.relativePath,
                    root: root
                )
            )
        }
        for rule in project.rules {
            guard let root = roots[rule.bundleID] else { throw WQPatchError.invalidBundle }
            try SecurePatchFileSystem.validateWritableParents(
                for: [rule.relativePath],
                root: root
            )
        }
        for target in directoryPlan where target.preexistingIdentity == nil {
            guard let root = roots[target.bundleID] else { throw WQPatchError.invalidBundle }
            try SecurePatchFileSystem.validateWritableParents(
                for: [target.relativePath],
                root: root
            )
        }

        try fileManager.createDirectory(at: backupRoot, withIntermediateDirectories: true)
        try SecurePatchFileSystem.validateDirectory(backupRoot)
        let projectDirectory = backupRoot.appendingPathComponent(project.id.uuidString, isDirectory: true)
        try fileManager.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        try SecurePatchFileSystem.validateDirectory(projectDirectory)
        let transactionID = UUID()
        let transactionDirectory = projectDirectory.appendingPathComponent(transactionID.uuidString, isDirectory: true)
        try fileManager.createDirectory(at: transactionDirectory, withIntermediateDirectories: false)
        try SecurePatchFileSystem.validateDirectory(transactionDirectory)

        var records: [Record] = []
        do {
            for (index, rule) in project.rules.enumerated() {
                guard let root = roots[rule.bundleID] else { throw WQPatchError.invalidBundle }
                let snapshot = try SecurePatchFileSystem.readFile(
                    relativePath: rule.relativePath,
                    root: root,
                    allowMissing: true
                )
                let originalName: String?
                let originalDigest: Data?
                let originalMode: UInt16?
                if let snapshot {
                    originalName = "original-\(index).bin"
                    originalDigest = WQPatchCodec.digest(snapshot.data)
                    originalMode = snapshot.mode
                    try writeSupportFile(snapshot.data, name: originalName!, directory: transactionDirectory, mode: snapshot.mode)
                    guard try readSupportFile(name: originalName!, directory: transactionDirectory) == snapshot.data else {
                        throw WQPatchError.applyFailed
                    }
                } else {
                    originalName = nil
                    originalDigest = nil
                    originalMode = nil
                }

                records.append(Record(
                    ruleID: rule.id,
                    bundleID: rule.bundleID,
                    relativePath: rule.relativePath,
                    originalExisted: snapshot != nil,
                    originalBackup: originalName,
                    originalDigest: originalDigest,
                    originalMode: originalMode,
                    replacementMode: snapshot?.mode ?? 0o600,
                    replacementDigest: WQPatchCodec.digest(rule.replacementData),
                    recoveryFile: nil,
                    recoveryMode: nil
                ))
            }
        } catch {
            try? fileManager.removeItem(at: transactionDirectory)
            throw error
        }

        var journal = Journal(
            schemaVersion: schemaVersion,
            transactionID: transactionID,
            projectID: project.id,
            sourceRuleID: sourceRuleID,
            bundleID: primaryBundleID,
            containerFingerprint: try SecurePatchFileSystem.fingerprint(primaryRoot),
            createdAt: Date(),
            status: .prepared,
            records: records,
            createdDirectories: [],
            recoveryDirectoryName: nil,
            bundleIdentifiers: bundleIDs,
            containerFingerprints: try Dictionary(uniqueKeysWithValues: roots.map {
                ($0.key, try SecurePatchFileSystem.fingerprint($0.value))
            }),
            createdDirectoryTargets: [],
            declaredDirectoryTargets: declaredDirectoryTargets,
            directoryPlan: directoryPlan,
            createdDirectoryIdentities: [],
            integrityTag: nil,
            pendingDirectoryTarget: nil
        )
        let journalURL = transactionDirectory.appendingPathComponent(journalName)
        do {
            try beforeJournalWrite?("prepared")
            try writeJournal(&journal, to: journalURL)
            try afterJournalWrite?("prepared")
        } catch {
            try? fileManager.removeItem(at: transactionDirectory)
            throw WQPatchError.applyFailed
        }

        do {
            journal.status = .applying
            try beforeJournalWrite?("applying")
            try writeJournal(&journal, to: journalURL)
            try afterJournalWrite?("applying")
            for (index, planEntry) in directoryPlan.enumerated() {
                guard let root = roots[planEntry.bundleID] else { throw WQPatchError.invalidBundle }
                try verifyDirectoryPlan(journal, roots: roots, allowRemovedOwned: false)
                guard planEntry.preexistingIdentity == nil else { continue }
                let target = TargetPath(
                    bundleID: planEntry.bundleID,
                    relativePath: planEntry.relativePath
                )
                journal.pendingDirectoryTarget = target
                try writeJournal(&journal, to: journalURL)
                try beforeDirectoryCreate?(index)
                let identity = try SecurePatchFileSystem.createDirectory(
                    relativePath: planEntry.relativePath,
                    root: root,
                    afterMkdir: { try afterDirectoryMkdir?(index) }
                )
                let created = CreatedDirectory(
                    bundleID: planEntry.bundleID,
                    relativePath: planEntry.relativePath,
                    identity: identity
                )
                journal.createdDirectoryIdentities?.append(created)
                journal.createdDirectoryTargets?.append(TargetPath(
                    bundleID: planEntry.bundleID,
                    relativePath: planEntry.relativePath
                ))
                journal.pendingDirectoryTarget = nil
                try writeJournal(&journal, to: journalURL)
                try afterDirectoryCreate?(index)
            }
            try verifyDirectoryPlan(journal, roots: roots, allowRemovedOwned: false)
            for (index, record) in records.enumerated() {
                try beforeWrite?(index)
                guard let bundleID = record.bundleID,
                      let root = roots[bundleID] else {
                    throw WQPatchError.invalidBundle
                }
                let current = try SecurePatchFileSystem.readFile(
                    relativePath: record.relativePath,
                    root: root,
                    allowMissing: true
                )
                try verify(current, against: record.originalExisted ? record.originalDigest : nil,
                           absentAllowed: !record.originalExisted)
                guard project.rules[index].id == record.ruleID else { throw WQPatchError.applyFailed }
                let replacement = project.rules[index].replacementData
                try SecurePatchFileSystem.atomicReplace(
                    replacement,
                    relativePath: record.relativePath,
                    root: root,
                    expectedCurrentDigest: record.originalDigest,
                    expectedAbsent: !record.originalExisted,
                    expectedCurrentMode: record.originalMode,
                    mode: record.replacementMode
                )
                guard try SecurePatchFileSystem.digestFile(relativePath: record.relativePath, root: root)
                    == record.replacementDigest else {
                    throw WQPatchError.applyFailed
                }
            }
            journal.status = .applied
            try beforeJournalWrite?("applied")
            try writeJournal(&journal, to: journalURL)
            try afterJournalWrite?("applied")
            return WQPatchTransactionReceipt(
                transactionID: transactionID,
                projectID: project.id,
                journalURL: journalURL
            )
        } catch {
            let operationError = error
            do {
                try rollbackApply(
                    journal: &journal,
                    transactionDirectory: transactionDirectory,
                    roots: roots,
                    fileManager: fileManager
                )
                journal.status = .rolledBack
                try writeJournal(&journal, to: journalURL)
            } catch {
                throw WQPatchError.recoveryRequired
            }
            throw operationError
        }
    }

    static func restore(
        projectID: UUID,
        sourceRuleID: UUID? = nil,
        transactionID: UUID? = nil,
        containerRoot: URL,
        backupRoot: URL,
        beforeWrite: ((Int) throws -> Void)? = nil,
        beforeDirectoryRemoval: ((Int) throws -> Void)? = nil,
        afterDirectoryQuarantine: ((Int) throws -> Void)? = nil,
        afterDirectoryRemoval: ((Int) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws {
        let bundleIDs = try restoreTraceStep("resolve bundle ID for single-root Restore") {
            try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
                guard let journal = try restoreTraceStep(
                    "load active journal for bundle resolution",
                    operation: { () throws -> Journal? in
                        try activeJournal(
                            projectID: projectID,
                            sourceRuleID: sourceRuleID,
                            backupRoot: backupRoot,
                            fileManager: fileManager,
                            restoreDiagnostics: true
                        )
                    }
                ) else {
                    restoreTrace("CONDITION FAIL: no active journal for project \(projectID)")
                    throw WQPatchError.restoreFailed
                }
                return try restoreTraceStep("derive journal bundle identifiers") {
                    try journalBundleIdentifiers(journal)
                }
            }
        }
        guard bundleIDs.count == 1, let bundleID = bundleIDs.first else {
            restoreTrace("CONDITION FAIL: single-root Restore has bundleIDs=\(bundleIDs)")
            throw WQPatchError.multipleBundlesUnsupported
        }
        try restore(
            projectID: projectID,
            sourceRuleID: sourceRuleID,
            transactionID: transactionID,
            containerRoots: [bundleID: containerRoot],
            backupRoot: backupRoot,
            beforeWrite: beforeWrite,
            beforeDirectoryRemoval: beforeDirectoryRemoval,
            afterDirectoryQuarantine: afterDirectoryQuarantine,
            afterDirectoryRemoval: afterDirectoryRemoval,
            fileManager: fileManager
        )
    }

    static func restore(
        projectID: UUID,
        sourceRuleID: UUID? = nil,
        transactionID: UUID? = nil,
        containerRoots: [String: URL],
        backupRoot: URL,
        beforeWrite: ((Int) throws -> Void)? = nil,
        beforeDirectoryRemoval: ((Int) throws -> Void)? = nil,
        afterDirectoryQuarantine: ((Int) throws -> Void)? = nil,
        afterDirectoryRemoval: ((Int) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws {
        do {
            try restoreTraceStep("lock backup root and run restoreLocked", includeErrorDetails: false) {
                try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
                    try restoreLocked(
                        projectID: projectID,
                        sourceRuleID: sourceRuleID,
                        transactionID: transactionID,
                        containerRoots: containerRoots,
                        backupRoot: backupRoot,
                        beforeWrite: beforeWrite,
                        beforeDirectoryRemoval: beforeDirectoryRemoval,
                        afterDirectoryQuarantine: afterDirectoryQuarantine,
                        afterDirectoryRemoval: afterDirectoryRemoval,
                        fileManager: fileManager
                    )
                }
            }
        } catch {
            let operationError = error
            restoreTraceError("RESTORE BODY ERROR", error: operationError)
            if let patchError = operationError as? WQPatchError {
                switch patchError {
                case .journalKeyMissing, .journalKeyAccessDenied, .journalKeychainFailure,
                     .journalCorrupt, .journalTooLarge, .journalStructureInvalid:
                    throw patchError
                default:
                    break
                }
            }
            do {
                try restoreTraceStep("persist failed Restore attempt", includeErrorDetails: false) {
                    try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
                        try recordRestoreAttempt(
                            projectID: projectID,
                            sourceRuleID: sourceRuleID,
                            backupRoot: backupRoot,
                            result: "failed",
                            fileManager: fileManager,
                            restoreDiagnostics: true
                        )
                    }
                }
            } catch {
                restoreTraceError("FAILED RESTORE ATTEMPT JOURNAL PERSISTENCE ERROR", error: error)
                throw WQPatchError.recoveryRequired
            }
            throw operationError
        }
    }

    private static func restoreLocked(
        projectID: UUID,
        sourceRuleID: UUID?,
        transactionID: UUID?,
        containerRoots suppliedRoots: [String: URL],
        backupRoot: URL,
        beforeWrite: ((Int) throws -> Void)?,
        beforeDirectoryRemoval: ((Int) throws -> Void)?,
        afterDirectoryQuarantine: ((Int) throws -> Void)?,
        afterDirectoryRemoval: ((Int) throws -> Void)?,
        fileManager: FileManager
    ) throws {
#if WQPATCH_TESTING
        var lastCompletedRestoreStep = "restoreLocked entry"
#endif
        func restoreLockedStep<T>(
            _ name: String,
            enabled: Bool = true,
            operation: () throws -> T
        ) throws -> T {
            let result = try restoreTraceStep(
                name,
                enabled: enabled,
                includeErrorDetails: false,
                operation: operation
            )
#if WQPATCH_TESTING
            lastCompletedRestoreStep = name
#endif
            return result
        }

        guard var journal = try restoreLockedStep(
            "validate and load active journal",
            operation: { () throws -> Journal? in
                try activeJournal(
                    projectID: projectID,
                    sourceRuleID: sourceRuleID,
                    backupRoot: backupRoot,
                    fileManager: fileManager,
                    restoreDiagnostics: true
                )
            }
        ) else {
            restoreTrace("CONDITION FAIL: active journal not found")
            throw WQPatchError.restoreFailed
        }
        let recordSummary = journal.records.map { record in
            let originalMode = record.originalMode.map { String($0) } ?? "nil"
            return "\(record.relativePath):original=\(record.originalExisted):replacementMode=\(record.replacementMode):originalMode=\(originalMode)"
        }
        let directoryPlanSummary = (journal.directoryPlan ?? []).map { entry in
            "\(entry.bundleID):\(entry.relativePath)=\(identityDescription(entry.preexistingIdentity))"
        }
        let ownedDirectorySummary = (journal.createdDirectoryIdentities ?? []).map { entry in
            "\(entry.bundleID):\(entry.relativePath)=\(identityDescription(entry.identity))"
        }
        let pendingTargetSummary = journal.pendingDirectoryTarget.map {
            "\($0.bundleID):\($0.relativePath)"
        } ?? "nil"
#if WQPATCH_TESTING
        let journalTraceMessage: String = [
            "JOURNAL: schema=\(journal.schemaVersion) status=\(journal.status)",
            "project=\(journal.projectID) transaction=\(journal.transactionID)",
            "tagBytes=\(journal.integrityTag?.count ?? 0)",
            "pending=\(pendingTargetSummary) records=\(recordSummary)",
            "directoryPlan=\(directoryPlanSummary) ownedDirectories=\(ownedDirectorySummary)"
        ].joined(separator: " ")
        restoreTrace(journalTraceMessage)
#endif
        if let transactionID, journal.transactionID != transactionID {
            restoreTrace(
                "CONDITION FAIL: requested transaction \(transactionID), journal has \(journal.transactionID)"
            )
            throw WQPatchError.restoreFailed
        }
        let roots = try restoreLockedStep("validate container roots and fingerprints") {
            try rootsForJournal(journal, suppliedRoots: suppliedRoots, restoreDiagnostics: true)
        }
        restoreTrace("ROOTS: \(roots.map { "\($0.key)=\($0.value.path)" })")
        let transactionDirectory = journalURL(for: journal, backupRoot: backupRoot)
        if journal.schemaVersion < schemaVersion {
            let legacyCreatedDirectoryTargets = try restoreLockedStep("validate legacy directory ownership") {
                try directoryTargets(in: journal)
            }
            guard legacyCreatedDirectoryTargets.isEmpty else {
                restoreTrace(
                    "CONDITION FAIL: legacy journal has created directory targets \(legacyCreatedDirectoryTargets)"
                )
                throw WQPatchError.recoveryRequired
            }
        }

        if journal.status == .restoring {
            try restoreLockedStep("recover interrupted Restore") {
                try recoverInterruptedRestore(
                    journal: &journal,
                    transactionDirectory: transactionDirectory,
                    roots: roots
                )
            }
        }
        if journal.status == .prepared || journal.status == .applying {
            try restoreLockedStep("rollback incomplete Apply") {
                try rollbackApply(
                    journal: &journal,
                    transactionDirectory: transactionDirectory,
                    roots: roots,
                    fileManager: fileManager
                )
            }
            journal.status = .rolledBack
            try restoreLockedStep("persist rolled-back journal") {
                try writeJournal(&journal, to: journalURL(for: journal, backupRoot: backupRoot))
            }
            return
        }
        guard journal.status == .applied else {
            restoreTrace("CONDITION FAIL: Restore requires status=applied, found \(journal.status)")
            throw WQPatchError.restoreFailed
        }

        for record in journal.records {
            let recordLabel = "\(record.bundleID ?? journal.bundleID):\(record.relativePath)"
            let rootURL: URL = try restoreLockedStep("resolve target root \(recordLabel)") {
                try root(for: record, journal: journal, roots: roots)
            }
            traceFilesystemIdentity(
                at: rootURL.appendingPathComponent(record.relativePath),
                label: "target before Restore validation \(recordLabel)"
            )
            let current = try restoreLockedStep("read current target \(recordLabel)") {
                try SecurePatchFileSystem.readFile(
                    relativePath: record.relativePath,
                    root: rootURL,
                    allowMissing: false
                )
            }
            let replacementMatches = current.map {
                WQPatchCodec.digest($0.data) == record.replacementDigest
                    && $0.mode == record.replacementMode
            } ?? false
            restoreTrace(
                "TARGET STATE: \(recordLabel) present=\(current != nil) bytes=\(current?.data.count ?? 0) " +
                    "mode=\(current.map { String($0.mode) } ?? "nil") " +
                    "replacementDigestMatches=\(current.map { WQPatchCodec.digest($0.data) == record.replacementDigest } ?? false) " +
                    "replacementModeMatches=\(current.map { $0.mode == record.replacementMode } ?? false)"
            )
            guard replacementMatches else {
                restoreTrace("CONDITION FAIL: current target does not match applied replacement \(recordLabel)")
                throw WQPatchError.targetModified
            }
            if record.originalExisted {
                guard let name = record.originalBackup,
                      let expected = record.originalDigest else {
                    restoreTrace("CONDITION FAIL: original target lacks backup name or digest \(recordLabel)")
                    throw WQPatchError.restoreFailed
                }
                let original = try restoreLockedStep("read original backup \(name)") {
                    try readSupportFile(name: name, directory: transactionDirectory)
                }
                let originalDigestMatches = WQPatchCodec.digest(original) == expected
                restoreTrace(
                    "ORIGINAL BACKUP: \(recordLabel) bytes=\(original.count) digestMatches=\(originalDigestMatches)"
                )
                guard originalDigestMatches else {
                    restoreTrace("CONDITION FAIL: original backup digest mismatch \(recordLabel)")
                    throw WQPatchError.restoreFailed
                }
            }
        }

        let recoveryDirectory = transactionDirectory.appendingPathComponent(
            "recovery-\(UUID().uuidString)",
            isDirectory: true
        )
        try restoreLockedStep("create recovery directory") {
            try fileManager.createDirectory(at: recoveryDirectory, withIntermediateDirectories: false)
        }
        try restoreLockedStep("validate recovery directory") {
            try SecurePatchFileSystem.validateDirectory(recoveryDirectory)
        }
        for (index, record) in journal.records.enumerated() {
            let recordLabel = "\(record.bundleID ?? journal.bundleID):\(record.relativePath)"
            let rootURL: URL = try restoreLockedStep("resolve recovery snapshot root \(recordLabel)") {
                try root(for: record, journal: journal, roots: roots)
            }
            guard let current = try restoreLockedStep(
                "read recovery snapshot target \(recordLabel)",
                operation: {
                    try SecurePatchFileSystem.readFile(
                        relativePath: record.relativePath,
                        root: rootURL,
                        allowMissing: false
                    )
                }
            ) else {
                restoreTrace("CONDITION FAIL: target missing while snapshotting for recovery \(recordLabel)")
                throw WQPatchError.restoreFailed
            }
            let recoveryName = "current-\(index).bin"
            try restoreLockedStep("save recovery snapshot \(recoveryName)") {
                try writeSupportFile(current.data, name: recoveryName, directory: recoveryDirectory, mode: current.mode)
            }
            journal.records[index].recoveryFile = recoveryName
            journal.records[index].recoveryMode = current.mode
        }
        journal.status = .restoring
        journal.recoveryDirectoryName = recoveryDirectory.lastPathComponent
        try restoreLockedStep("persist restoring journal") {
            try writeJournal(&journal, to: journalURL(for: journal, backupRoot: backupRoot))
        }

        do {
            for (index, record) in journal.records.enumerated().reversed() {
                try restoreLockedStep("before-write hook record \(index)") {
                    try beforeWrite?(index)
                }
                let recordLabel = "\(record.bundleID ?? journal.bundleID):\(record.relativePath)"
                let rootURL: URL = try restoreLockedStep(
                    "resolve write root \(recordLabel)",
                    operation: {
                        try root(for: record, journal: journal, roots: roots)
                    }
                )
                if record.originalExisted {
                    guard let backupName = record.originalBackup else {
                        restoreTrace("CONDITION FAIL: original backup name missing for \(recordLabel)")
                        throw WQPatchError.restoreFailed
                    }
                    let original = try restoreLockedStep("read restore payload \(backupName)") {
                        try readSupportFile(name: backupName, directory: transactionDirectory)
                    }
                    try restoreLockedStep("atomically restore original file \(recordLabel)") {
                        try SecurePatchFileSystem.atomicReplace(
                            original,
                            relativePath: record.relativePath,
                            root: rootURL,
                            expectedCurrentDigest: record.replacementDigest,
                            expectedAbsent: false,
                            expectedCurrentMode: record.replacementMode,
                            mode: record.originalMode ?? 0o600
                        )
                    }
                    let restoredDigest = try restoreLockedStep("verify restored file digest \(recordLabel)") {
                        try SecurePatchFileSystem.digestFile(relativePath: record.relativePath, root: rootURL)
                    }
                    let restored = try restoreLockedStep("read restored file mode \(recordLabel)") {
                        try SecurePatchFileSystem.readFile(
                            relativePath: record.relativePath,
                            root: rootURL,
                            allowMissing: false
                        )
                    }
                    let restoredDigestMatches = restoredDigest == record.originalDigest
                    let restoredModeMatches = record.originalMode.map { $0 == restored?.mode } ?? false
                    restoreTrace(
                        "RESTORED FILE STATE: \(recordLabel) digestMatches=\(restoredDigestMatches) " +
                            "mode=\(restored.map { String($0.mode) } ?? "nil") " +
                            "expectedMode=\(record.originalMode.map { String($0) } ?? "nil")"
                    )
                    guard restoredDigestMatches else {
                        restoreTrace("CONDITION FAIL: restored file digest mismatch \(recordLabel)")
                        throw WQPatchError.restoreFailed
                    }
                    guard record.originalMode != nil, restoredModeMatches else {
                        restoreTrace("CONDITION FAIL: restored file mode mismatch \(recordLabel)")
                        throw WQPatchError.restoreFailed
                    }
                } else {
                    try restoreLockedStep("remove newly created target \(recordLabel)") {
                        try SecurePatchFileSystem.removeFile(
                            relativePath: record.relativePath,
                            root: rootURL,
                            expectedDigest: record.replacementDigest,
                            expectedMode: record.replacementMode
                        )
                    }
                }
            }
            do {
                try restoreLockedStep("validate directory plan and remove owned directories") {
                    try removeCreatedDirectories(
                        journal,
                        roots: roots,
                        beforeRemove: beforeDirectoryRemoval,
                        afterQuarantine: afterDirectoryQuarantine,
                        afterRemove: afterDirectoryRemoval
                    )
                }
            } catch let directoryError {
                restoreTraceError("DIRECTORY REMOVAL ERROR BEFORE WRAPPING", error: directoryError)
                throw DirectoryRemovalFailure()
            }
            journal.status = Status.restored
            journal.restoreAttempts = (journal.restoreAttempts ?? []) + [
                RestoreAttempt(attemptedAt: Date(), result: "restored")
            ]
            try restoreLockedStep("persist restored journal") {
                try writeJournal(&journal, to: journalURL(for: journal, backupRoot: backupRoot))
            }
            do {
                try fileManager.removeItem(at: recoveryDirectory)
            } catch {
                restoreTraceError("RECOVERY DIRECTORY CLEANUP SECONDARY ERROR", error: error)
            }
        } catch {
            let operationError = error
            if operationError is DirectoryRemovalFailure {
                restoreTrace("RESTORE ROLLBACK AFTER DIRECTORY REMOVAL FAILURE")
            } else {
                restoreTraceError("RESTORE ORIGINAL ERROR BEFORE ROLLBACK", error: operationError)
            }
#if WQPATCH_TESTING
            restoreTrace("LAST RESTORE STEP COMPLETED BEFORE FAILURE: \(lastCompletedRestoreStep)")
#endif
            do {
                try restoreLockedStep("rollback partial Restore") {
                    try rollbackRestore(
                        journal: journal,
                        transactionDirectory: transactionDirectory,
                        roots: roots
                    )
                }
                if operationError is DirectoryRemovalFailure {
                    restoreTrace("CONDITION: directory removal failed; retain restoring journal for recovery")
                    try restoreLockedStep("persist journal after directory-removal failure") {
                        try writeJournal(&journal, to: journalURL(for: journal, backupRoot: backupRoot))
                    }
                } else {
                    journal.status = Status.applied
                    journal.recoveryDirectoryName = nil
                    for index in journal.records.indices {
                        journal.records[index].recoveryFile = nil
                        journal.records[index].recoveryMode = nil
                    }
                    try restoreLockedStep("persist journal after Restore rollback") {
                        try writeJournal(&journal, to: journalURL(for: journal, backupRoot: backupRoot))
                    }
                    do {
                        try fileManager.removeItem(at: recoveryDirectory)
                    } catch {
                        restoreTraceError("RECOVERY DIRECTORY CLEANUP AFTER ROLLBACK SECONDARY ERROR", error: error)
                    }
                }
            } catch {
                restoreTraceError("RESTORE ROLLBACK OR RECOVERY SECONDARY ERROR", error: error)
#if WQPATCH_TESTING
                restoreTrace("LAST RESTORE STEP COMPLETED BEFORE SECONDARY FAILURE: \(lastCompletedRestoreStep)")
#endif
                throw WQPatchError.recoveryRequired
            }
            if operationError is DirectoryRemovalFailure {
                throw WQPatchError.recoveryRequired
            }
            throw operationError
        }
    }

    private static func recordRestoreAttempt(
        projectID: UUID,
        sourceRuleID: UUID?,
        backupRoot: URL,
        result: String,
        fileManager: FileManager,
        restoreDiagnostics: Bool = false
    ) throws {
        guard var journal = try activeJournal(
            projectID: projectID,
            sourceRuleID: sourceRuleID,
            backupRoot: backupRoot,
            fileManager: fileManager,
            restoreDiagnostics: restoreDiagnostics
        ) else { return }
        guard journal.schemaVersion == schemaVersion, journal.integrityTag != nil else {
            return
        }
        journal.restoreAttempts = (journal.restoreAttempts ?? []) + [
            RestoreAttempt(attemptedAt: Date(), result: result)
        ]
        try restoreTraceStep(
            "write failed Restore attempt journal",
            enabled: restoreDiagnostics,
            includeErrorDetails: false
        ) {
            try writeJournal(&journal, to: journalURL(for: journal, backupRoot: backupRoot))
        }
    }

    static func backupInventory(
        projectID: UUID,
        projectName: String,
        packagePath: String,
        backupRoots: [URL],
        fileManager: FileManager = .default
    ) throws -> [[String: Any]] {
        var inventory: [[String: Any]] = []
        for backupRoot in backupRoots where fileManager.fileExists(atPath: backupRoot.path) {
            try SecurePatchFileSystem.validateDirectory(backupRoot)
            let projectDirectory = backupRoot.appendingPathComponent(projectID.uuidString, isDirectory: true)
            guard fileManager.fileExists(atPath: projectDirectory.path) else { continue }
            try SecurePatchFileSystem.validateDirectory(projectDirectory)
            let transactions = try fileManager.contentsOfDirectory(
                at: projectDirectory,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: []
            )
            for transactionDirectory in transactions {
                var item: [String: Any] = [
                    "projectID": projectID.uuidString,
                    "projectName": projectName,
                    "packagePath": packagePath,
                    "transactionID": transactionDirectory.lastPathComponent,
                    "backupRoot": backupRoot.path,
                    "integrity": "invalid",
                    "status": "invalid",
                    "contents": [],
                    "restoreAttempts": []
                ]
                do {
                    let values = try transactionDirectory.resourceValues(
                        forKeys: [.isDirectoryKey, .isSymbolicLinkKey]
                    )
                    guard values.isDirectory == true,
                          values.isSymbolicLink != true,
                          let transactionID = UUID(uuidString: transactionDirectory.lastPathComponent) else {
                        throw WQPatchError.recoveryRequired
                    }
                    let journalURL = transactionDirectory.appendingPathComponent(journalName)
                    let journalValues = try journalURL.resourceValues(
                        forKeys: [.isRegularFileKey, .isSymbolicLinkKey]
                    )
                    guard journalValues.isRegularFile == true,
                          journalValues.isSymbolicLink != true else {
                        throw WQPatchError.recoveryRequired
                    }
                    let journal = try readJournal(journalURL)
                    guard journal.projectID == projectID,
                          journal.transactionID == transactionID else {
                        throw WQPatchError.recoveryRequired
                    }
                    let bundleIDs = try journalBundleIdentifiers(journal)
                    try validateJournalContents(journal, bundleIDs: bundleIDs)
                    let createdDirectoryTargets = try directoryTargets(in: journal)
                    let legacyDirectoryOwnershipUnverified = journal.schemaVersion < schemaVersion
                        && !createdDirectoryTargets.isEmpty
                    let directoryOperationUnresolved = journal.pendingDirectoryTarget != nil
                    var contents: [[String: Any]] = []
                    for record in journal.records {
                        guard try WQPatchCodec.canonicalRelative(record.relativePath) == record.relativePath,
                              bundleIDs.contains(record.bundleID ?? journal.bundleID),
                              !record.replacementDigest.isEmpty else {
                            throw WQPatchError.recoveryRequired
                        }
                        var content: [String: Any] = [
                            "ruleID": record.ruleID.uuidString,
                            "bundleID": record.bundleID ?? journal.bundleID,
                            "path": record.relativePath,
                            "replacementDigest": record.replacementDigest,
                            "originalExisted": record.originalExisted
                        ]
                        if record.originalExisted {
                            guard let name = record.originalBackup,
                                  let digest = record.originalDigest else {
                                throw WQPatchError.recoveryRequired
                            }
                            let original = try readSupportFile(name: name, directory: transactionDirectory)
                            guard WQPatchCodec.digest(original) == digest else {
                                throw WQPatchError.recoveryRequired
                            }
                            content["originalBytes"] = original.count
                        } else if record.originalBackup != nil || record.originalDigest != nil {
                            throw WQPatchError.recoveryRequired
                        }
                        contents.append(content)
                    }
                    if journal.status == .restoring {
                        guard let name = journal.recoveryDirectoryName,
                              name.hasPrefix("recovery-"),
                              UUID(uuidString: String(name.dropFirst("recovery-".count))) != nil else {
                            throw WQPatchError.recoveryRequired
                        }
                        let recoveryDirectory = transactionDirectory.appendingPathComponent(
                            name,
                            isDirectory: true
                        )
                        try SecurePatchFileSystem.validateDirectory(recoveryDirectory)
                        for record in journal.records {
                            guard let recoveryName = record.recoveryFile,
                                  let recoveryMode = record.recoveryMode,
                                  WQPatchCodec.digest(try readSupportFile(
                                    name: recoveryName,
                                    directory: recoveryDirectory
                                  )) == record.replacementDigest,
                                  recoveryMode == record.replacementMode else {
                                throw WQPatchError.recoveryRequired
                            }
                        }
                    }
                    item["integrity"] = "valid"
                    item["journalAuthentication"] = journal.schemaVersion == schemaVersion
                        ? "authenticated"
                        : "legacy_unverified"
                    item["status"] = legacyDirectoryOwnershipUnverified || directoryOperationUnresolved
                        ? "recovery_required"
                        : journal.status.rawValue
                    if let sourceRuleID = journal.sourceRuleID {
                        item["sourceRuleID"] = sourceRuleID.uuidString
                    }
                    item["bundleID"] = journal.bundleID
                    item["bundleIdentifiers"] = bundleIDs
                    item["directories"] = try declaredDirectoryTargets(in: journal).map {
                        ["bundleID": $0.bundleID, "path": $0.relativePath]
                    }
                    item["createdAt"] = journal.createdAt
                    item["contents"] = contents
                    item["restoreAttempts"] = (journal.restoreAttempts ?? []).map {
                        ["attemptedAt": $0.attemptedAt, "result": $0.result]
                    }
                    item.removeValue(forKey: "error")
                } catch {
                    item["error"] = error.localizedDescription
                    if Self.isRecoveryStateError(error) {
                        item["status"] = WQPatchInstallationState.recoveryRequired.rawValue
                        item["state"] = WQPatchInstallationState.recoveryRequired.rawValue
                    }
                }
                inventory.append(item)
            }
        }
        return inventory.sorted {
            let left = $0["createdAt"] as? Date ?? .distantPast
            let right = $1["createdAt"] as? Date ?? .distantPast
            return left > right
        }
    }

    static func activeReceipt(
        projectID: UUID,
        backupRoot: URL,
        fileManager: FileManager = .default
    ) throws -> WQPatchTransactionReceipt? {
        guard fileManager.fileExists(atPath: backupRoot.path) else { return nil }
        return try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
            try validatedActiveReceiptLocked(
                projectID: projectID,
                sourceRuleID: nil,
                backupRoot: backupRoot,
                fileManager: fileManager
            )
        }
    }

    static func validatedActiveReceipt(
        projectID: UUID,
        sourceRuleID: UUID? = nil,
        backupRoot: URL,
        fileManager: FileManager = .default
    ) throws -> WQPatchTransactionReceipt? {
        guard fileManager.fileExists(atPath: backupRoot.path) else { return nil }
        return try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
            try validatedActiveReceiptLocked(
                projectID: projectID,
                sourceRuleID: sourceRuleID,
                backupRoot: backupRoot,
                fileManager: fileManager
            )
        }
    }

    private static func isRecoveryStateError(_ error: Error) -> Bool {
        guard let patchError = error as? WQPatchError else { return false }
        switch patchError {
        case .recoveryRequired, .journalKeyMissing, .journalKeyAccessDenied,
             .journalKeychainFailure, .journalCorrupt, .journalTooLarge,
             .journalStructureInvalid:
            return true
        default:
            return false
        }
    }

    static func hasActiveTransaction(
        projectID: UUID,
        backupRoot: URL,
        fileManager: FileManager = .default
    ) throws -> Bool {
        guard fileManager.fileExists(atPath: backupRoot.path) else { return false }
        return try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
            try validatedActiveReceiptLocked(
                projectID: projectID,
                sourceRuleID: nil,
                includeRuleScopedTransactions: true,
                backupRoot: backupRoot,
                fileManager: fileManager
            ) != nil
        }
    }

    static func activeRuleReceipt(
        projectID: UUID,
        ruleID: UUID,
        bundleID: String,
        relativePath: String,
        backupRoot: URL,
        fileManager: FileManager
    ) throws -> WQPatchTransactionReceipt? {
        guard let details = try activeRuleDetails(
            projectID: projectID,
            ruleID: ruleID,
            backupRoot: backupRoot,
            fileManager: fileManager
        ) else {
            return nil
        }
        guard details.bundleID == bundleID,
              details.relativePath == relativePath else {
            throw WQPatchError.recoveryRequired
        }
        return details.receipt
    }

    static func activeRuleDetails(
        projectID: UUID,
        ruleID: UUID,
        backupRoot: URL,
        fileManager: FileManager = .default
    ) throws -> WQPatchRuleTransactionDetails? {
        guard let receipt = try validatedActiveReceipt(
            projectID: projectID,
            sourceRuleID: ruleID,
            backupRoot: backupRoot,
            fileManager: fileManager
        ) else {
            return nil
        }
        let journal = try readJournal(receipt.journalURL)
        guard journal.sourceRuleID == ruleID,
              journal.records.count == 1,
              let record = journal.records.first,
              record.ruleID == ruleID,
              try WQPatchCodec.canonicalBundle(record.bundleID ?? journal.bundleID)
                == (record.bundleID ?? journal.bundleID),
              try WQPatchCodec.canonicalRelative(record.relativePath) == record.relativePath else {
            throw WQPatchError.recoveryRequired
        }
        return WQPatchRuleTransactionDetails(
            receipt: receipt,
            bundleID: record.bundleID ?? journal.bundleID,
            relativePath: record.relativePath,
            status: journal.status.rawValue
        )
    }

    static func activeRuleStatus(
        projectID: UUID,
        ruleID: UUID,
        bundleID: String,
        relativePath: String,
        backupRoot: URL,
        fileManager: FileManager = .default
    ) throws -> (status: String, transactionID: String)? {
        guard let details = try activeRuleDetails(
            projectID: projectID,
            ruleID: ruleID,
            backupRoot: backupRoot,
            fileManager: fileManager
        ) else {
            return nil
        }
        guard details.bundleID == bundleID,
              details.relativePath == relativePath else {
            throw WQPatchError.recoveryRequired
        }
        return (details.status, details.receipt.transactionID.uuidString)
    }

    static func inspectInstallation(
        project: WQPatchProject,
        containerRoot: URL,
        backupRoots: [URL],
        fileManager: FileManager = .default
    ) throws -> [String: Any] {
        guard project.allBundleIdentifiers.count == 1,
              let bundleID = project.allBundleIdentifiers.first else {
            throw WQPatchError.multipleBundlesUnsupported
        }
        return try inspectInstallation(
            project: project,
            containerRoots: [bundleID: containerRoot],
            backupRoots: backupRoots,
            fileManager: fileManager
        )
    }

    static func inspectInstallation(
        project: WQPatchProject,
        containerRoots: [String: URL],
        backupRoots: [URL],
        fileManager: FileManager = .default
    ) throws -> [String: Any] {
        try WQPatchCodec.validate(project)
        let bundleIDs = project.allBundleIdentifiers
        let roots = try canonicalRoots(containerRoots, for: bundleIDs)
        var journal: Journal?
        for backupRoot in backupRoots where fileManager.fileExists(atPath: backupRoot.path) {
            let candidate: Journal?
            do {
                candidate = try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
                    try activeJournal(projectID: project.id, backupRoot: backupRoot, fileManager: fileManager)
                }
            } catch {
                return installationReport(
                    .recoveryRequired,
                    project: project,
                    matchedTargets: 0,
                    detail: error.localizedDescription
                )
            }
            if let candidate {
                guard journal == nil else { throw WQPatchError.recoveryRequired }
                journal = candidate
            }
        }

        if let journal {
            let journalBundleIDs: [String]
            let journalRoots: [String: URL]
            do {
                journalBundleIDs = try journalBundleIdentifiers(journal)
                journalRoots = try rootsForJournal(journal, suppliedRoots: roots)
            } catch {
                return installationReport(
                    .recoveryRequired,
                    project: project,
                    matchedTargets: 0,
                    transactionID: journal.transactionID,
                    detail: "The active journal fingerprints or destination records do not match."
                )
            }
            guard Set(journalBundleIDs) == Set(bundleIDs),
                  journalRoots.count == roots.count,
                  journal.records.count == project.rules.count else {
                return installationReport(
                    .recoveryRequired,
                    project: project,
                    matchedTargets: 0,
                    transactionID: journal.transactionID,
                    detail: "The active journal does not match this package and container."
                )
            }
            let journalDirectories = try declaredDirectoryTargets(in: journal)
            let projectDirectories = Set(project.directories.map {
                TargetPath(bundleID: $0.bundleID, relativePath: $0.relativePath)
            })
            if journal.schemaVersion < schemaVersion {
                let legacyCreatedDirectoryTargets = try directoryTargets(in: journal)
                if !legacyCreatedDirectoryTargets.isEmpty {
                    return installationReport(
                        .recoveryRequired,
                        project: project,
                        matchedTargets: 0,
                        transactionID: journal.transactionID,
                        detail: "The legacy journal does not authenticate its directory ownership."
                    )
                }
            }
            if journal.schemaVersion >= 4 {
                guard Set(journalDirectories) == projectDirectories else {
                    return installationReport(
                        .recoveryRequired,
                        project: project,
                        matchedTargets: 0,
                        transactionID: journal.transactionID,
                        detail: "The active journal directory targets do not match this package."
                    )
                }
            } else if journal.records.isEmpty {
                let expectedDirectories = Set(try requiredDirectories(for: project))
                guard !project.directories.isEmpty,
                      journalDirectories.allSatisfy({ expectedDirectories.contains($0) }) else {
                    return installationReport(
                        .recoveryRequired,
                        project: project,
                        matchedTargets: 0,
                        transactionID: journal.transactionID,
                        detail: "The legacy directory journal does not match this package."
                    )
                }
            }
            let records = Dictionary(uniqueKeysWithValues: journal.records.map { ($0.ruleID, $0) })
            guard project.rules.allSatisfy({ rule in
                guard let record = records[rule.id] else { return false }
                return (record.bundleID ?? journal.bundleID) == rule.bundleID
                    && record.relativePath == rule.relativePath
                    && record.replacementDigest == WQPatchCodec.digest(rule.replacementData)
            }) else {
                return installationReport(
                    .recoveryRequired,
                    project: project,
                    matchedTargets: 0,
                    detail: "The active journal contents do not match this package."
                )
            }
            guard journal.status == .applied else {
                return installationReport(
                    .recoveryRequired,
                    project: project,
                    matchedTargets: 0,
                    detail: "An interrupted transaction needs recovery."
                )
            }

            var presentDirectories = 0
            for directory in project.directories {
                guard let root = roots[directory.bundleID] else {
                    throw WQPatchError.recoveryRequired
                }
                do {
                    if try SecurePatchFileSystem.directoryExists(
                        relativePath: directory.relativePath,
                        root: root
                    ) {
                        presentDirectories += 1
                    }
                } catch {
                    return installationReport(
                        .recoveryRequired,
                        project: project,
                        matchedTargets: 0,
                        transactionID: journal.transactionID,
                        detail: "A patch directory target is missing, unsafe, or no longer a directory."
                    )
                }
            }
            let missingDirectories = project.directories.count - presentDirectories
            var replacements = 0
            var originals = 0
            var modified = 0
            for rule in project.rules {
                guard let record = records[rule.id] else { throw WQPatchError.recoveryRequired }
                guard let root = roots[rule.bundleID] else { throw WQPatchError.recoveryRequired }
                let current = try SecurePatchFileSystem.readFile(
                    relativePath: rule.relativePath,
                    root: root,
                    allowMissing: true
                )
                if let current,
                   WQPatchCodec.digest(current.data) == record.replacementDigest,
                   current.mode == record.replacementMode {
                    replacements += 1
                } else if record.originalExisted,
                          let current,
                          let originalDigest = record.originalDigest,
                          WQPatchCodec.digest(current.data) == originalDigest,
                          current.mode == record.originalMode {
                    originals += 1
                } else if !record.originalExisted, current == nil {
                    originals += 1
                } else {
                    modified += 1
                }
            }
            let state: WQPatchInstallationState
            let detail: String
            if modified > 0 {
                state = .modified
                detail = "One or more patch targets differ from both the patch and its recorded originals."
            } else if missingDirectories > 0 {
                if presentDirectories > 0 || replacements > 0 {
                    state = .partiallyApplied
                    detail = "Some patch directory targets are missing."
                } else {
                    state = .recoveryRequired
                    detail = "The active journal says applied, but its directory targets are missing."
                }
            } else if replacements == project.rules.count {
                state = .installed
                detail = "All patch targets match the active transaction."
            } else if replacements > 0 && originals > 0 {
                state = .partiallyApplied
                detail = "Some targets match the patch and others match their recorded originals."
            } else if replacements == 0 && originals == project.rules.count {
                state = .recoveryRequired
                detail = "The active journal says applied, but no target contains the patch."
            } else {
                state = .recoveryRequired
                detail = "The active transaction does not match the filesystem."
            }
            return installationReport(
                state,
                project: project,
                matchedTargets: replacements + presentDirectories,
                transactionID: journal.transactionID,
                detail: detail
            )
        }

        let individualStates: [(
            state: WQPatchInstallationState,
            transactionID: UUID?,
            detail: String
        )] = try project.rules.map { rule in
            guard let root = roots[rule.bundleID] else { throw WQPatchError.recoveryRequired }
            do {
                return try inspectRuleState(
                    project: project,
                    rule: rule,
                    containerRoot: root,
                    backupRoots: backupRoots,
                    fileManager: fileManager
                )
            } catch WQPatchError.recoveryRequired {
                return (
                    state: .recoveryRequired,
                    transactionID: nil,
                    detail: "An individual rule journal or destination fingerprint is inconsistent."
                )
            }
        }
        let installedCount = individualStates.filter { $0.state == .installed }.count
        if individualStates.contains(where: { $0.state != .notInstalled }) {
            let state: WQPatchInstallationState
            let detail: String
            if individualStates.contains(where: { $0.state == .modified }) {
                state = .modified
                detail = "One or more individually replaced targets were modified afterward."
            } else if individualStates.contains(where: { $0.state == .recoveryRequired }) {
                state = .recoveryRequired
                detail = "An individual rule transaction is incomplete or inconsistent."
            } else if installedCount == project.rules.count {
                state = .installed
                detail = "All patch rules have valid individual replacement transactions."
            } else {
                state = .partiallyApplied
                detail = "Some patch rules have valid individual replacement transactions."
            }
            return installationReport(
                state,
                project: project,
                matchedTargets: installedCount,
                transactionID: individualStates.compactMap { $0.transactionID }.first,
                detail: detail
            )
        }

        var replacements = 0
        for rule in project.rules {
            guard let root = roots[rule.bundleID] else { throw WQPatchError.recoveryRequired }
            if let current = try SecurePatchFileSystem.readFile(
                relativePath: rule.relativePath,
                root: root,
                allowMissing: true
            ), WQPatchCodec.digest(current.data) == WQPatchCodec.digest(rule.replacementData) {
                replacements += 1
            }
        }
        if replacements > 0 {
            return installationReport(
                .recoveryRequired,
                project: project,
                matchedTargets: replacements,
                detail: "Patch content is present, but no valid active journal proves ownership."
            )
        }
        return installationReport(
            .notInstalled,
            project: project,
            matchedTargets: 0,
            detail: "No patch target matches the package and no active transaction exists."
        )
    }

    static func inspectRuleOperation(
        project: WQPatchProject,
        ruleID: UUID,
        containerRoot: URL,
        backupRoots: [URL],
        fileManager: FileManager = .default
    ) throws -> [String: Any] {
        try WQPatchCodec.validate(project)
        guard let rule = project.rules.first(where: { $0.id == ruleID }) else {
            throw WQPatchError.invalidProject
        }
        let result = try inspectRuleState(
            project: project,
            rule: rule,
            containerRoot: containerRoot,
            backupRoots: backupRoots,
            fileManager: fileManager
        )
        var report: [String: Any] = [
            "state": result.state.rawValue,
            "detail": result.detail,
            "ruleID": rule.id.uuidString,
            "bundleID": rule.bundleID,
            "relativePath": rule.relativePath
        ]
        if let transactionID = result.transactionID {
            report["transactionID"] = transactionID.uuidString
        }
        return report
    }

    private static func inspectRuleState(
        project: WQPatchProject,
        rule: WQPatchRule,
        containerRoot: URL,
        backupRoots: [URL],
        fileManager: FileManager
    ) throws -> (
        state: WQPatchInstallationState,
        transactionID: UUID?,
        detail: String
    ) {
        let root = try SecurePatchFileSystem.canonicalRoot(containerRoot)
        var active: Journal?
        for backupRoot in backupRoots where fileManager.fileExists(atPath: backupRoot.path) {
            guard let receipt = try activeRuleReceipt(
                projectID: project.id,
                ruleID: rule.id,
                bundleID: rule.bundleID,
                relativePath: rule.relativePath,
                backupRoot: backupRoot,
                fileManager: fileManager
            ) else {
                continue
            }
            guard active == nil else { throw WQPatchError.recoveryRequired }
            active = try readJournal(receipt.journalURL)
        }

        guard let journal = active else {
            let current = try SecurePatchFileSystem.readFile(
                relativePath: rule.relativePath,
                root: root,
                allowMissing: true
            )
            if let current,
               WQPatchCodec.digest(current.data) == WQPatchCodec.digest(rule.replacementData) {
                return (.recoveryRequired, nil, "Patch content exists without a matching rule journal.")
            }
            return (.notInstalled, nil, "No individual replacement transaction exists for this rule.")
        }

        let suppliedRoots = [rule.bundleID: root]
        let journalRoots = try rootsForJournal(journal, suppliedRoots: suppliedRoots)
        guard journal.sourceRuleID == rule.id,
              journal.records.count == 1,
              let record = journal.records.first,
              record.ruleID == rule.id,
              record.bundleID == rule.bundleID,
              record.relativePath == rule.relativePath,
              record.replacementDigest == WQPatchCodec.digest(rule.replacementData) else {
            return (.recoveryRequired, journal.transactionID, "The rule journal does not match the current rule.")
        }
        guard journal.status == .applied else {
            return (.recoveryRequired, journal.transactionID, "The rule transaction is incomplete.")
        }
        guard let targetRoot = journalRoots[rule.bundleID] else {
            return (.recoveryRequired, journal.transactionID, "The rule destination cannot be resolved.")
        }
        let current = try SecurePatchFileSystem.readFile(
            relativePath: rule.relativePath,
            root: targetRoot,
            allowMissing: true
        )
        if let current,
           WQPatchCodec.digest(current.data) == record.replacementDigest,
           current.mode == record.replacementMode {
            return (.installed, journal.transactionID, "The target matches the active rule transaction.")
        }
        if record.originalExisted,
           let current,
           let originalDigest = record.originalDigest,
           WQPatchCodec.digest(current.data) == originalDigest,
           current.mode == record.originalMode {
            return (.recoveryRequired, journal.transactionID, "The journal is active but the original file is present.")
        }
        if !record.originalExisted, current == nil {
            return (.recoveryRequired, journal.transactionID, "The journal is active but its replacement is absent.")
        }
        return (.modified, journal.transactionID, "The target no longer matches the rule transaction.")
    }

    private static func installationReport(
        _ state: WQPatchInstallationState,
        project: WQPatchProject,
        matchedTargets: Int,
        transactionID: UUID? = nil,
        detail: String
    ) -> [String: Any] {
        var report: [String: Any] = [
            "state": state.rawValue,
            "detail": detail,
            "projectID": project.id.uuidString,
            "projectName": project.name,
            "bundleID": project.allBundleIdentifiers.first ?? "",
            "bundleIdentifiers": project.allBundleIdentifiers,
            "matchedTargets": matchedTargets,
            "totalTargets": project.rules.count + project.directories.count
        ]
        if let transactionID {
            report["transactionID"] = transactionID.uuidString
        }
        return report
    }

    private static func validatedActiveReceiptLocked(
        projectID: UUID,
        sourceRuleID: UUID?,
        includeRuleScopedTransactions: Bool = false,
        backupRoot: URL,
        fileManager: FileManager,
        restoreDiagnostics: Bool = false
    ) throws -> WQPatchTransactionReceipt? {
        try restoreTraceStep("validate backup root \(backupRoot.path)", enabled: restoreDiagnostics) {
            try SecurePatchFileSystem.validateDirectory(backupRoot)
        }
        let projectURL = backupRoot.appendingPathComponent(projectID.uuidString, isDirectory: true)
        guard fileManager.fileExists(atPath: projectURL.path) else { return nil }
        let projectValues = try restoreTraceStep("inspect project transaction directory", enabled: restoreDiagnostics) {
            try projectURL.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        }
        guard projectValues.isSymbolicLink != true else {
            if restoreDiagnostics {
                restoreTrace("CONDITION FAIL: project transaction path is a symbolic link \(projectURL.path)")
            }
            throw WQPatchError.recoveryRequired
        }
        guard projectValues.isDirectory == true else { return nil }

        let transactionDirectories = try restoreTraceStep("list transaction directories", enabled: restoreDiagnostics) {
            try fileManager.contentsOfDirectory(
                at: projectURL,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: []
            )
        }
        if restoreDiagnostics {
            restoreTrace("TRANSACTION DIRECTORY COUNT: \(transactionDirectories.count)")
        }
        var active: [(Journal, URL)] = []
        for directory in transactionDirectories {
            let values = try restoreTraceStep(
                "inspect transaction directory \(directory.lastPathComponent)",
                enabled: restoreDiagnostics
            ) {
                try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            }
            guard values.isDirectory == true,
                  values.isSymbolicLink != true,
                  UUID(uuidString: directory.lastPathComponent) != nil else {
                if restoreDiagnostics {
                    restoreTrace(
                        "CONDITION FAIL: invalid transaction directory path=\(directory.path) " +
                            "isDirectory=\(String(describing: values.isDirectory)) " +
                            "isSymbolicLink=\(String(describing: values.isSymbolicLink))"
                    )
                }
                throw WQPatchError.recoveryRequired
            }
            let journalURL = directory.appendingPathComponent(journalName)
            guard fileManager.fileExists(atPath: journalURL.path) else {
                if restoreDiagnostics {
                    restoreTrace("CONDITION FAIL: transaction journal missing \(journalURL.path)")
                }
                throw WQPatchError.recoveryRequired
            }
            let journalValues = try restoreTraceStep(
                "inspect transaction journal file",
                enabled: restoreDiagnostics
            ) {
                try journalURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            }
            guard journalValues.isRegularFile == true,
                  journalValues.isSymbolicLink != true else {
                if restoreDiagnostics {
                    restoreTrace(
                        "CONDITION FAIL: journal is not a regular non-symlink file " +
                            "path=\(journalURL.path) isRegular=\(String(describing: journalValues.isRegularFile)) " +
                            "isSymbolicLink=\(String(describing: journalValues.isSymbolicLink))"
                    )
                }
                throw WQPatchError.recoveryRequired
            }
            let journal = try restoreTraceStep("read and authenticate journal", enabled: restoreDiagnostics) {
                try readJournal(journalURL)
            }
            guard journal.projectID == projectID,
                  journal.transactionID.uuidString == directory.lastPathComponent else {
                if restoreDiagnostics {
                    restoreTrace(
                        "CONDITION FAIL: journal IDs do not match location " +
                            "journalProject=\(journal.projectID) requestedProject=\(projectID) " +
                            "journalTransaction=\(journal.transactionID) directory=\(directory.lastPathComponent)"
                    )
                }
                throw WQPatchError.recoveryRequired
            }
            let bundleIDs = try restoreTraceStep("derive journal bundle identifiers", enabled: restoreDiagnostics) {
                try journalBundleIdentifiers(journal)
            }
            try restoreTraceStep("validate journal structure and directory plan", enabled: restoreDiagnostics) {
                try validateJournalContents(
                    journal,
                    bundleIDs: bundleIDs,
                    restoreDiagnostics: restoreDiagnostics
                )
            }
            for record in journal.records {
                guard bundleIDs.contains(record.bundleID ?? journal.bundleID),
                      try WQPatchCodec.canonicalRelative(record.relativePath) == record.relativePath,
                      !record.replacementDigest.isEmpty else {
                    if restoreDiagnostics {
                        restoreTrace(
                            "CONDITION FAIL: invalid journal record path or bundle " +
                                "bundle=\(record.bundleID ?? journal.bundleID) path=\(record.relativePath)"
                        )
                    }
                    throw WQPatchError.recoveryRequired
                }
                if record.originalExisted {
                    guard let backupName = record.originalBackup,
                          let expectedDigest = record.originalDigest else {
                        if restoreDiagnostics {
                            restoreTrace("CONDITION FAIL: missing original backup metadata for \(record.relativePath)")
                        }
                        throw WQPatchError.recoveryRequired
                    }
                    let backupData = try restoreTraceStep(
                        "read original backup for \(record.relativePath)",
                        enabled: restoreDiagnostics
                    ) {
                        try readSupportFile(name: backupName, directory: directory)
                    }
                    let backupMatches = WQPatchCodec.digest(backupData) == expectedDigest
                    if restoreDiagnostics {
                        restoreTrace(
                            "ORIGINAL BACKUP VALIDATION: path=\(record.relativePath) " +
                                "bytes=\(backupData.count) digestMatches=\(backupMatches)"
                        )
                    }
                    guard backupMatches else {
                        if restoreDiagnostics {
                            restoreTrace("CONDITION FAIL: original backup digest mismatch for \(record.relativePath)")
                        }
                        throw WQPatchError.recoveryRequired
                    }
                } else if record.originalBackup != nil || record.originalDigest != nil {
                    if restoreDiagnostics {
                        restoreTrace("CONDITION FAIL: new target has unexpected original backup metadata \(record.relativePath)")
                    }
                    throw WQPatchError.recoveryRequired
                }
            }
            if journal.status == .restoring {
                guard let recoveryName = journal.recoveryDirectoryName,
                      recoveryName.hasPrefix("recovery-"),
                      UUID(uuidString: String(recoveryName.dropFirst("recovery-".count))) != nil else {
                    if restoreDiagnostics {
                        restoreTrace("CONDITION FAIL: restoring journal has invalid recovery directory name")
                    }
                    throw WQPatchError.recoveryRequired
                }
                let recoveryDirectory = directory.appendingPathComponent(
                    recoveryName,
                    isDirectory: true
                )
                try restoreTraceStep("validate active recovery directory", enabled: restoreDiagnostics) {
                    try SecurePatchFileSystem.validateDirectory(recoveryDirectory)
                }
                for record in journal.records {
                    guard let recoveryFile = record.recoveryFile,
                          let recoveryMode = record.recoveryMode else {
                        if restoreDiagnostics {
                            restoreTrace("CONDITION FAIL: missing recovery file metadata for \(record.relativePath)")
                        }
                        throw WQPatchError.recoveryRequired
                    }
                    let recoveryData = try restoreTraceStep(
                        "read recovery file for \(record.relativePath)",
                        enabled: restoreDiagnostics
                    ) {
                        try readSupportFile(name: recoveryFile, directory: recoveryDirectory)
                    }
                    let recoveryDigestMatches = WQPatchCodec.digest(recoveryData) == record.replacementDigest
                    let recoveryModeMatches = recoveryMode == record.replacementMode
                    if restoreDiagnostics {
                        restoreTrace(
                            "RECOVERY FILE VALIDATION: path=\(record.relativePath) " +
                                "digestMatches=\(recoveryDigestMatches) modeMatches=\(recoveryModeMatches)"
                        )
                    }
                    guard recoveryDigestMatches, recoveryModeMatches else {
                        if restoreDiagnostics {
                            restoreTrace("CONDITION FAIL: recovery file mismatch for \(record.relativePath)")
                        }
                        throw WQPatchError.recoveryRequired
                    }
                }
            }
            switch journal.status {
            case .prepared, .applying, .applied, .restoring:
                if includeRuleScopedTransactions || journal.sourceRuleID == sourceRuleID {
                    active.append((journal, journalURL))
                }
            case .restored, .rolledBack:
                continue
            }
        }
        guard active.count <= 1 else {
            if restoreDiagnostics {
                restoreTrace("CONDITION FAIL: multiple active transactions found count=\(active.count)")
            }
            throw WQPatchError.recoveryRequired
        }
        guard let (journal, url) = active.first else { return nil }
        return WQPatchTransactionReceipt(
            transactionID: journal.transactionID,
            projectID: journal.projectID,
            journalURL: url
        )
    }

    private static func ensureNoActiveTransaction(
        project: WQPatchProject,
        sourceRuleID: UUID?,
        backupRoot: URL,
        fileManager: FileManager
    ) throws {
        guard fileManager.fileExists(atPath: backupRoot.path) else { return }
        try SecurePatchFileSystem.validateDirectory(backupRoot)
        let projectDirectories = try fileManager.contentsOfDirectory(
            at: backupRoot,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
            options: [.skipsHiddenFiles]
        )
        let requestedTargets = project.rules.map {
            TargetPath(bundleID: $0.bundleID, relativePath: $0.relativePath)
        } + project.directories.map {
            TargetPath(bundleID: $0.bundleID, relativePath: $0.relativePath)
        }
        for projectDirectory in projectDirectories {
            guard let existingProjectID = UUID(uuidString: projectDirectory.lastPathComponent) else { continue }
            let projectValues = try projectDirectory.resourceValues(
                forKeys: [.isDirectoryKey, .isSymbolicLinkKey]
            )
            guard projectValues.isDirectory == true, projectValues.isSymbolicLink != true else {
                throw WQPatchError.recoveryRequired
            }
            let transactionDirectories = try fileManager.contentsOfDirectory(
                at: projectDirectory,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: [.skipsHiddenFiles]
            )
            for transactionDirectory in transactionDirectories {
                let transactionValues = try transactionDirectory.resourceValues(
                    forKeys: [.isDirectoryKey, .isSymbolicLinkKey]
                )
                guard transactionValues.isDirectory == true, transactionValues.isSymbolicLink != true else {
                    throw WQPatchError.recoveryRequired
                }
                let journalURL = transactionDirectory.appendingPathComponent(journalName)
                guard fileManager.fileExists(atPath: journalURL.path) else { continue }
                let journal = try readJournal(journalURL)
                guard journal.projectID == existingProjectID,
                      journal.transactionID.uuidString == transactionDirectory.lastPathComponent else {
                    throw WQPatchError.recoveryRequired
                }
                let journalBundleIDs = try journalBundleIdentifiers(journal)
                try validateJournalContents(journal, bundleIDs: journalBundleIDs)
                switch journal.status {
                case .prepared, .applying, .applied, .restoring:
                    if journal.projectID == project.id {
                        guard let sourceRuleID,
                              let activeRuleID = journal.sourceRuleID,
                              sourceRuleID != activeRuleID else {
                            throw WQPatchError.projectAlreadyApplied
                        }
                    }
                    let activeTargets = journal.records.map {
                        TargetPath(
                            bundleID: $0.bundleID ?? journal.bundleID,
                            relativePath: $0.relativePath
                        )
                    } + (try declaredDirectoryTargets(in: journal))
                    for requested in requestedTargets {
                        for active in activeTargets where requested.bundleID == active.bundleID
                            && pathsOverlap(requested.relativePath, active.relativePath) {
                            throw WQPatchError.projectAlreadyApplied
                        }
                    }
                case .restored, .rolledBack:
                    continue
                }
            }
        }
    }

    private static func pathsOverlap(_ first: String, _ second: String) -> Bool {
        let first = WQPatchCodec.collisionPath(first)
        let second = WQPatchCodec.collisionPath(second)
        return first == second || first.hasPrefix(second + "/") || second.hasPrefix(first + "/")
    }

    private static func requiredDirectories(for project: WQPatchProject) throws -> [TargetPath] {
        var result = Set<TargetPath>()
        for directory in project.directories {
            let components = try WQPatchCodec.canonicalRelative(directory.relativePath).split(separator: "/").map(String.init)
            for count in 1...components.count {
                result.insert(TargetPath(
                    bundleID: directory.bundleID,
                    relativePath: components.prefix(count).joined(separator: "/")
                ))
            }
        }
        for rule in project.rules {
            let components = try WQPatchCodec.canonicalRelative(rule.relativePath).split(separator: "/").map(String.init)
            if components.count > 1 {
                for count in 1..<components.count {
                    result.insert(TargetPath(
                        bundleID: rule.bundleID,
                        relativePath: components.prefix(count).joined(separator: "/")
                    ))
                }
            }
        }
        return result.sorted(by: targetPathSort)
    }

    private static func rollbackApply(
        journal: inout Journal,
        transactionDirectory: URL,
        roots: [String: URL],
        fileManager: FileManager
    ) throws {
        if let pendingTarget = journal.pendingDirectoryTarget {
            guard let root = roots[pendingTarget.bundleID] else {
                throw WQPatchError.recoveryRequired
            }
            guard try SecurePatchFileSystem.directoryIdentity(
                relativePath: pendingTarget.relativePath,
                root: root
            ) == nil else {
                throw WQPatchError.recoveryRequired
            }
            journal.pendingDirectoryTarget = nil
        }
        for record in journal.records.reversed() {
            let root = try root(for: record, journal: journal, roots: roots)
            let current = try SecurePatchFileSystem.readFile(
                relativePath: record.relativePath,
                root: root,
                allowMissing: true
            )
            if record.originalExisted {
                guard let originalDigest = record.originalDigest,
                      let originalMode = record.originalMode,
                      let backupName = record.originalBackup else {
                    throw WQPatchError.recoveryRequired
                }
                if let current {
                    let currentDigest = WQPatchCodec.digest(current.data)
                    if currentDigest == originalDigest {
                        guard current.mode == originalMode else {
                            throw WQPatchError.targetModified
                        }
                        continue
                    }
                    guard currentDigest == record.replacementDigest else {
                        throw WQPatchError.targetModified
                    }
                    guard current.mode == record.replacementMode else {
                        throw WQPatchError.targetModified
                    }
                }
                let original = try readSupportFile(name: backupName, directory: transactionDirectory)
                guard WQPatchCodec.digest(original) == originalDigest else {
                    throw WQPatchError.recoveryRequired
                }
                try SecurePatchFileSystem.atomicReplace(
                    original,
                    relativePath: record.relativePath,
                    root: root,
                    expectedCurrentDigest: current.map { WQPatchCodec.digest($0.data) },
                    expectedAbsent: current == nil,
                    expectedCurrentMode: current?.mode,
                    mode: originalMode
                )
                guard try SecurePatchFileSystem.digestFile(
                    relativePath: record.relativePath,
                    root: root
                ) == originalDigest,
                let restored = try SecurePatchFileSystem.readFile(
                    relativePath: record.relativePath,
                    root: root,
                    allowMissing: false
                ),
                restored.mode == originalMode else {
                    throw WQPatchError.recoveryRequired
                }
            } else if let current {
                guard WQPatchCodec.digest(current.data) == record.replacementDigest else {
                    throw WQPatchError.targetModified
                }
                try SecurePatchFileSystem.removeFile(
                    relativePath: record.relativePath,
                    root: root,
                    expectedDigest: record.replacementDigest,
                    expectedMode: record.replacementMode
                )
            }
        }
        try removeCreatedDirectories(journal, roots: roots)
    }

    private static func rollbackRestore(
        journal: Journal,
        transactionDirectory: URL,
        roots: [String: URL]
    ) throws {
        guard let recoveryName = journal.recoveryDirectoryName else {
            restoreTrace("CONDITION FAIL: interrupted Restore has no recovery directory name")
            throw WQPatchError.recoveryRequired
        }
        let recoveryDirectory = transactionDirectory.appendingPathComponent(recoveryName, isDirectory: true)
        for record in journal.records {
            let recordLabel = "\(record.bundleID ?? journal.bundleID):\(record.relativePath)"
            let rootURL: URL = try restoreTraceStep(
                "resolve rollback root \(recordLabel)",
                includeErrorDetails: false,
                operation: {
                    try root(for: record, journal: journal, roots: roots)
                }
            )
            guard let recoveryFile = record.recoveryFile else {
                restoreTrace("CONDITION FAIL: interrupted Restore lacks recovery file for \(recordLabel)")
                throw WQPatchError.recoveryRequired
            }
            let restoredCurrent = try restoreTraceStep(
                "read rollback snapshot \(recoveryFile)",
                includeErrorDetails: false
            ) {
                try readSupportFile(name: recoveryFile, directory: recoveryDirectory)
            }
            let current = try SecurePatchFileSystem.readFile(
                relativePath: record.relativePath,
                root: rootURL,
                allowMissing: true
            )
            if let current {
                let currentDigest = WQPatchCodec.digest(current.data)
                let isOriginal = record.originalDigest.map { $0 == currentDigest } == true
                    && record.originalMode.map { $0 == current.mode } == true
                let isReplacement = currentDigest == record.replacementDigest
                    && current.mode == record.replacementMode
                guard isOriginal || isReplacement else {
                    restoreTrace(
                        "CONDITION FAIL: rollback current target matches neither original nor replacement " +
                            "\(recordLabel) mode=\(current.mode)"
                    )
                    throw WQPatchError.targetModified
                }
            }
            try restoreTraceStep(
                "restore replacement from rollback snapshot \(recordLabel)",
                includeErrorDetails: false
            ) {
                try SecurePatchFileSystem.atomicReplace(
                    restoredCurrent,
                    relativePath: record.relativePath,
                    root: rootURL,
                    expectedCurrentDigest: current.map { WQPatchCodec.digest($0.data) },
                    expectedAbsent: current == nil,
                    expectedCurrentMode: current?.mode,
                    mode: record.recoveryMode ?? 0o600
                )
            }
            let restoredDigest = try SecurePatchFileSystem.digestFile(relativePath: record.relativePath, root: rootURL)
            let restored = try SecurePatchFileSystem.readFile(
                relativePath: record.relativePath,
                root: rootURL,
                allowMissing: false
            )
            let digestMatches = restoredDigest == record.replacementDigest
            let modeMatches = restored?.mode == record.recoveryMode
            if !digestMatches || !modeMatches {
                restoreTrace(
                    "CONDITION FAIL: rollback snapshot verification failed \(recordLabel) " +
                        "digestMatches=\(digestMatches) mode=\(String(describing: restored?.mode)) " +
                        "expectedMode=\(String(describing: record.recoveryMode))"
                )
                throw WQPatchError.recoveryRequired
            }
        }
    }

    private static func recoverInterruptedRestore(
        journal: inout Journal,
        transactionDirectory: URL,
        roots: [String: URL]
    ) throws {
        let recoveryName = journal.recoveryDirectoryName
        do {
            try restoreTraceStep("restore pre-Restore replacement state", includeErrorDetails: false) {
                try rollbackRestore(journal: journal, transactionDirectory: transactionDirectory, roots: roots)
            }
            journal.status = .applied
            journal.recoveryDirectoryName = nil
            for index in journal.records.indices {
                journal.records[index].recoveryFile = nil
                journal.records[index].recoveryMode = nil
            }
            try restoreTraceStep("persist recovered applied journal", includeErrorDetails: false) {
                try writeJournal(&journal, to: transactionDirectory.appendingPathComponent(journalName))
            }
            if let recoveryName {
                do {
                    try FileManager.default.removeItem(at: transactionDirectory.appendingPathComponent(recoveryName))
                } catch {
                    restoreTraceError("INTERRUPTED RESTORE RECOVERY DIRECTORY CLEANUP ERROR", error: error)
                }
            }
        } catch {
            restoreTraceError("INTERRUPTED RESTORE RECOVERY SECONDARY ERROR", error: error)
            throw WQPatchError.recoveryRequired
        }
    }

    private static func canonicalRoots(
        _ suppliedRoots: [String: URL],
        for bundleIDs: [String]
    ) throws -> [String: URL] {
        guard !bundleIDs.isEmpty,
              Set(bundleIDs).count == bundleIDs.count,
              Set(suppliedRoots.keys) == Set(bundleIDs) else {
            throw WQPatchError.invalidBundle
        }
        var roots: [String: URL] = [:]
        var resolvedPaths = Set<String>()
        for bundleID in bundleIDs {
            guard try WQPatchCodec.canonicalBundle(bundleID) == bundleID,
                  !bundleID.hasPrefix("group."),
                  !bundleID.hasPrefix("systemgroup."),
                  let supplied = suppliedRoots[bundleID] else {
                throw WQPatchError.invalidBundle
            }
            let root = try SecurePatchFileSystem.canonicalRoot(supplied)
            guard resolvedPaths.allSatisfy({
                root.path != $0
                    && !root.path.hasPrefix($0 + "/")
                    && !$0.hasPrefix(root.path + "/")
            }) else {
                throw WQPatchError.invalidBundle
            }
            resolvedPaths.insert(root.path)
            roots[bundleID] = root
        }
        return roots
    }

    private static func journalBundleIdentifiers(_ journal: Journal) throws -> [String] {
        guard (minimumJournalSchemaVersion...schemaVersion).contains(journal.schemaVersion),
              try WQPatchCodec.canonicalBundle(journal.bundleID) == journal.bundleID else {
            throw WQPatchError.recoveryRequired
        }
        let bundleIDs = journal.bundleIdentifiers ?? [journal.bundleID]
        guard !bundleIDs.isEmpty,
              bundleIDs.first == journal.bundleID,
              Set(bundleIDs).count == bundleIDs.count else {
            throw WQPatchError.recoveryRequired
        }
        for bundleID in bundleIDs {
            guard try WQPatchCodec.canonicalBundle(bundleID) == bundleID else {
                throw WQPatchError.recoveryRequired
            }
        }
        if journal.schemaVersion == 1 {
            guard journal.bundleIdentifiers == nil,
                  journal.containerFingerprints == nil,
                  journal.createdDirectoryTargets == nil,
                  journal.declaredDirectoryTargets == nil,
                  journal.records.allSatisfy({ $0.bundleID == nil }) else {
                throw WQPatchError.recoveryRequired
            }
        } else {
            guard journal.bundleIdentifiers != nil,
                  journal.containerFingerprints != nil,
                  journal.createdDirectoryTargets != nil,
                  journal.createdDirectories.isEmpty,
                  journal.records.allSatisfy({ record in
                      guard let bundleID = record.bundleID else { return false }
                      return bundleIDs.contains(bundleID)
                  }) else {
                throw WQPatchError.recoveryRequired
            }
            if journal.schemaVersion >= 5 {
                guard journal.declaredDirectoryTargets != nil,
                      journal.directoryPlan != nil,
                      journal.createdDirectoryIdentities != nil,
                      journal.integrityTag != nil else {
                    throw WQPatchError.recoveryRequired
                }
            } else if journal.schemaVersion == 4 {
                guard journal.declaredDirectoryTargets != nil else {
                    throw WQPatchError.recoveryRequired
                }
            } else {
                guard journal.declaredDirectoryTargets == nil else {
                    throw WQPatchError.recoveryRequired
                }
            }
            if journal.schemaVersion < 5 {
                guard journal.directoryPlan == nil,
                      journal.createdDirectoryIdentities == nil,
                      journal.integrityTag == nil,
                      journal.pendingDirectoryTarget == nil else {
                    throw WQPatchError.recoveryRequired
                }
            }
        }
        if journal.schemaVersion < 3 {
            guard journal.sourceRuleID == nil else { throw WQPatchError.recoveryRequired }
        }
        if let sourceRuleID = journal.sourceRuleID {
            guard journal.records.count == 1,
                  journal.records.first?.ruleID == sourceRuleID else {
                throw WQPatchError.recoveryRequired
            }
        }
        return bundleIDs
    }

    private static func validateJournalContents(
        _ journal: Journal,
        bundleIDs: [String],
        restoreDiagnostics: Bool = false
    ) throws {
        if !journal.records.isEmpty {
            try restoreTraceStep("validate journal file records", enabled: restoreDiagnostics) {
                try validateJournalRecords(
                    journal.records,
                    bundleIDs: bundleIDs,
                    legacyBundleID: journal.bundleID
                )
            }
        }
        let declaredTargets = try restoreTraceStep("validate declared directory targets", enabled: restoreDiagnostics) {
            try declaredDirectoryTargets(in: journal)
        }
        let createdTargets = try restoreTraceStep("validate owned directory targets", enabled: restoreDiagnostics) {
            try directoryTargets(in: journal)
        }
        if journal.records.isEmpty {
            guard journal.sourceRuleID == nil, !declaredTargets.isEmpty else {
                if restoreDiagnostics {
                    restoreTrace(
                        "CONDITION FAIL: empty journal records require no sourceRuleID and nonempty declarations " +
                            "sourceRuleID=\(String(describing: journal.sourceRuleID)) declaredCount=\(declaredTargets.count)"
                    )
                }
                throw WQPatchError.recoveryRequired
            }
        }

        let requiredTargets = try restoreTraceStep("derive required directory targets", enabled: restoreDiagnostics) {
            try requiredDirectoryTargets(
                records: journal.records,
                declaredTargets: declaredTargets,
                legacyBundleID: journal.bundleID
            )
        }
        if restoreDiagnostics {
            let display: (TargetPath) -> String = { "\($0.bundleID):\($0.relativePath)" }
            restoreTrace(
                "JOURNAL TARGET SETS: required=\(requiredTargets.map(display).sorted()) " +
                    "declared=\(declaredTargets.map(display)) owned=\(createdTargets.map(display))"
            )
        }
        guard createdTargets.allSatisfy({ requiredTargets.contains($0) }) else {
            if restoreDiagnostics {
                restoreTrace("CONDITION FAIL: owned directory targets are not a subset of required targets")
            }
            throw WQPatchError.recoveryRequired
        }
        if journal.schemaVersion == schemaVersion {
            guard let plan = journal.directoryPlan,
                  let createdIdentities = journal.createdDirectoryIdentities,
                  let storedCreatedTargets = journal.createdDirectoryTargets else {
                if restoreDiagnostics {
                    restoreTrace(
                        "CONDITION FAIL: v5 journal missing directory fields " +
                            "plan=\(journal.directoryPlan != nil) identities=\(journal.createdDirectoryIdentities != nil) " +
                            "targets=\(journal.createdDirectoryTargets != nil)"
                    )
                }
                throw WQPatchError.recoveryRequired
            }
            let planTargets = plan.map {
                TargetPath(bundleID: $0.bundleID, relativePath: $0.relativePath)
            }
            guard Set(planTargets) == requiredTargets,
                  planTargets.count == Set(planTargets).count else {
                if restoreDiagnostics {
                    let display: (TargetPath) -> String = { "\($0.bundleID):\($0.relativePath)" }
                    restoreTrace(
                        "CONDITION FAIL: directory plan differs from required targets " +
                            "plan=\(planTargets.map(display)) required=\(requiredTargets.map(display).sorted()) " +
                            "planCount=\(planTargets.count) uniquePlanCount=\(Set(planTargets).count)"
                    )
                }
                throw WQPatchError.recoveryRequired
            }
            let identityTargets = createdIdentities.map {
                TargetPath(bundleID: $0.bundleID, relativePath: $0.relativePath)
            }
            guard Set(identityTargets) == Set(storedCreatedTargets),
                  identityTargets.count == Set(identityTargets).count,
                  storedCreatedTargets.count == Set(storedCreatedTargets).count else {
                if restoreDiagnostics {
                    let display: (TargetPath) -> String = { "\($0.bundleID):\($0.relativePath)" }
                    restoreTrace(
                        "CONDITION FAIL: owned identity targets differ from stored targets " +
                            "identities=\(identityTargets.map(display)) stored=\(storedCreatedTargets.map(display))"
                    )
                }
                throw WQPatchError.recoveryRequired
            }
            for entry in plan {
                guard bundleIDs.contains(entry.bundleID),
                      try WQPatchCodec.canonicalRelative(entry.relativePath) == entry.relativePath,
                      entry.preexistingIdentity.map({ $0.device > 0 && $0.inode > 0 }) ?? true else {
                    if restoreDiagnostics {
                        restoreTrace(
                            "CONDITION FAIL: invalid planned directory bundle/path/identity " +
                                "\(entry.bundleID):\(entry.relativePath) identity=\(identityDescription(entry.preexistingIdentity))"
                        )
                    }
                    throw WQPatchError.recoveryRequired
                }
            }
            for created in createdIdentities {
                let target = TargetPath(bundleID: created.bundleID, relativePath: created.relativePath)
                guard bundleIDs.contains(created.bundleID),
                      created.identity.device > 0,
                      created.identity.inode > 0,
                      let entry = plan.first(where: {
                          $0.bundleID == created.bundleID && $0.relativePath == created.relativePath
                      }),
                      entry.preexistingIdentity == nil,
                      try WQPatchCodec.canonicalRelative(created.relativePath) == created.relativePath,
                      planTargets.contains(target) else {
                    if restoreDiagnostics {
                        restoreTrace(
                            "CONDITION FAIL: invalid owned directory identity entry " +
                                "\(created.bundleID):\(created.relativePath) identity=\(identityDescription(created.identity))"
                        )
                    }
                    throw WQPatchError.recoveryRequired
                }
            }
            if let pending = journal.pendingDirectoryTarget {
                guard journal.status == .applying,
                      bundleIDs.contains(pending.bundleID),
                      let entry = plan.first(where: {
                          $0.bundleID == pending.bundleID
                              && $0.relativePath == pending.relativePath
                      }),
                      entry.preexistingIdentity == nil,
                      !identityTargets.contains(pending),
                      !storedCreatedTargets.contains(pending),
                      try WQPatchCodec.canonicalRelative(pending.relativePath) == pending.relativePath else {
                    if restoreDiagnostics {
                        restoreTrace(
                            "CONDITION FAIL: invalid pending directory target " +
                                "\(pending.bundleID):\(pending.relativePath) status=\(journal.status)"
                        )
                    }
                    throw WQPatchError.recoveryRequired
                }
            }
        }
        for directory in declaredTargets {
            for record in journal.records where (record.bundleID ?? journal.bundleID) == directory.bundleID {
                guard record.relativePath != directory.relativePath,
                      !directory.relativePath.hasPrefix(record.relativePath + "/") else {
                    if restoreDiagnostics {
                        restoreTrace(
                            "CONDITION FAIL: declared directory overlaps file record " +
                                "\(directory.bundleID):\(directory.relativePath) with \(record.relativePath)"
                        )
                    }
                    throw WQPatchError.recoveryRequired
                }
            }
        }
    }

    private static func validateJournalRecords(
        _ records: [Record],
        bundleIDs: [String],
        legacyBundleID: String
    ) throws {
        guard !records.isEmpty else { throw WQPatchError.recoveryRequired }
        var ruleIDs = Set<UUID>()
        var targets: [TargetPath] = []
        for record in records {
            let bundleID = record.bundleID ?? legacyBundleID
            guard bundleIDs.contains(bundleID),
                  try WQPatchCodec.canonicalRelative(record.relativePath) == record.relativePath,
                  ruleIDs.insert(record.ruleID).inserted else {
                throw WQPatchError.recoveryRequired
            }
            let target = TargetPath(bundleID: bundleID, relativePath: record.relativePath)
            guard targets.allSatisfy({
                $0.bundleID != target.bundleID || !pathsOverlap($0.relativePath, target.relativePath)
            }) else {
                throw WQPatchError.recoveryRequired
            }
            targets.append(target)
        }
    }

    private static func requiredDirectoryTargets(
        records: [Record],
        declaredTargets: [TargetPath],
        legacyBundleID: String
    ) throws -> Set<TargetPath> {
        var required = Set<TargetPath>()
        for target in declaredTargets {
            let components = try WQPatchCodec.canonicalRelative(target.relativePath)
                .split(separator: "/")
                .map(String.init)
            for count in 1...components.count {
                required.insert(TargetPath(
                    bundleID: target.bundleID,
                    relativePath: components.prefix(count).joined(separator: "/")
                ))
            }
        }
        for record in records {
            let components = try WQPatchCodec.canonicalRelative(record.relativePath)
                .split(separator: "/")
                .map(String.init)
            if components.count > 1 {
                for count in 1..<components.count {
                    required.insert(TargetPath(
                        bundleID: record.bundleID ?? legacyBundleID,
                        relativePath: components.prefix(count).joined(separator: "/")
                    ))
                }
            }
        }
        return required
    }

    private static func rootsForJournal(
        _ journal: Journal,
        suppliedRoots: [String: URL],
        restoreDiagnostics: Bool = false
    ) throws -> [String: URL] {
        let bundleIDs = try journalBundleIdentifiers(journal)
        let roots = try canonicalRoots(suppliedRoots, for: bundleIDs)
        let fingerprints = journal.containerFingerprints
            ?? [journal.bundleID: journal.containerFingerprint]
        guard Set(fingerprints.keys) == Set(bundleIDs) else {
            if restoreDiagnostics {
                restoreTrace(
                    "CONDITION FAIL: fingerprint bundle keys \(Set(fingerprints.keys)) " +
                        "do not equal journal bundle IDs \(Set(bundleIDs))"
                )
            }
            throw WQPatchError.recoveryRequired
        }
        for bundleID in bundleIDs {
            guard let root = roots[bundleID],
                  let expected = fingerprints[bundleID] else {
                if restoreDiagnostics {
                    restoreTrace("CONDITION FAIL: missing root or fingerprint for bundle \(bundleID)")
                }
                throw WQPatchError.recoveryRequired
            }
            let actual = try restoreTraceStep(
                "compute container fingerprint for \(bundleID)",
                enabled: restoreDiagnostics
            ) {
                try SecurePatchFileSystem.fingerprint(root)
            }
            guard actual == expected else {
                if restoreDiagnostics {
                    restoreTrace(
                        "CONDITION FAIL: container fingerprint mismatch for \(bundleID) root=\(root.path)"
                    )
                }
                throw WQPatchError.recoveryRequired
            }
        }
        return roots
    }

    private static func root(
        for record: Record,
        journal: Journal,
        roots: [String: URL]
    ) throws -> URL {
        let bundleID = record.bundleID ?? journal.bundleID
        guard let root = roots[bundleID] else {
            throw WQPatchError.recoveryRequired
        }
        return root
    }

    private static func directoryTargets(in journal: Journal) throws -> [TargetPath] {
        let bundleIDs = try journalBundleIdentifiers(journal)
        let targets = journal.createdDirectoryTargets
            ?? journal.createdDirectories.map {
                TargetPath(bundleID: journal.bundleID, relativePath: $0)
            }
        var uniqueTargets = Set<TargetPath>()
        for target in targets {
            guard bundleIDs.contains(target.bundleID),
                  try WQPatchCodec.canonicalRelative(target.relativePath) == target.relativePath,
                  uniqueTargets.insert(target).inserted else {
                throw WQPatchError.recoveryRequired
            }
        }
        return targets
    }

    private static func declaredDirectoryTargets(in journal: Journal) throws -> [TargetPath] {
        let bundleIDs = try journalBundleIdentifiers(journal)
        let targets: [TargetPath]
        if let storedTargets = journal.declaredDirectoryTargets {
            targets = storedTargets
        } else if journal.records.isEmpty {
            targets = try directoryTargets(in: journal)
        } else {
            targets = []
        }
        var uniqueTargets = Set<TargetPath>()
        for target in targets {
            guard bundleIDs.contains(target.bundleID),
                  try WQPatchCodec.canonicalRelative(target.relativePath) == target.relativePath,
                  uniqueTargets.insert(target).inserted else {
                throw WQPatchError.recoveryRequired
            }
        }
        return targets
    }

    private static func removeCreatedDirectories(
        _ journal: Journal,
        roots: [String: URL],
        beforeRemove: ((Int) throws -> Void)? = nil,
        afterQuarantine: ((Int) throws -> Void)? = nil,
        afterRemove: ((Int) throws -> Void)? = nil
    ) throws {
        if journal.schemaVersion != schemaVersion || journal.integrityTag == nil {
            let legacyCreatedDirectoryTargets = try directoryTargets(in: journal)
            guard legacyCreatedDirectoryTargets.isEmpty else {
                restoreTrace(
                    "CONDITION FAIL: legacy directory cleanup has owned targets \(legacyCreatedDirectoryTargets)"
                )
                throw WQPatchError.recoveryRequired
            }
            return
        }
        restoreTrace(
            "DIRECTORY CLEANUP INPUT: schema=\(journal.schemaVersion) status=\(journal.status) " +
                "planCount=\(journal.directoryPlan?.count ?? 0) " +
                "owned=\((journal.createdDirectoryIdentities ?? []).map { "\($0.bundleID):\($0.relativePath)=\(identityDescription($0.identity))" })"
        )
        try verifyDirectoryPlan(journal, roots: roots, allowRemovedOwned: true)
        let ownedDirectories = journal.createdDirectoryIdentities ?? []
        var removedIndex = 0
        for bundleID in try journalBundleIdentifiers(journal).reversed() {
            guard let root = roots[bundleID] else { throw WQPatchError.recoveryRequired }
            let entries = ownedDirectories
                .filter { $0.bundleID == bundleID }
                .map { ($0.relativePath, $0.identity) }
                .sorted {
                    let leftDepth = $0.0.filter { $0 == "/" }.count
                    let rightDepth = $1.0.filter { $0 == "/" }.count
                    return leftDepth == rightDepth ? $0.0 > $1.0 : leftDepth > rightDepth
                }
            if !entries.isEmpty {
                    try restoreTraceStep(
                        "remove \(entries.count) owned directories for \(bundleID)",
                        includeErrorDetails: false
                    ) {
                        try SecurePatchFileSystem.removeEmptyDirectories(
                            entries,
                            root: root,
                            beforeRemove: { _ in
                                try beforeRemove?(removedIndex)
                            },
                            afterQuarantine: { _ in
                                try afterQuarantine?(removedIndex)
                            },
                            afterRemove: { _ in
                                try afterRemove?(removedIndex)
                                removedIndex += 1
                            }
                        )
                    }
            }
        }
    }

    private static func verifyDirectoryPlan(
        _ journal: Journal,
        roots: [String: URL],
        allowRemovedOwned: Bool
    ) throws {
        guard let plan = journal.directoryPlan,
              let owned = journal.createdDirectoryIdentities else {
            if journal.status == .restoring {
                restoreTrace(
                    "CONDITION FAIL: directory plan/owned identities missing " +
                        "plan=\(journal.directoryPlan != nil) owned=\(journal.createdDirectoryIdentities != nil)"
                )
            }
            throw WQPatchError.recoveryRequired
        }
        let diagnosing = journal.status == .restoring
        if diagnosing {
            restoreTrace(
                "VERIFY DIRECTORY PLAN START: allowRemovedOwned=\(allowRemovedOwned) " +
                    "planCount=\(plan.count) ownedCount=\(owned.count)"
            )
        }
        let ownedByTarget = Dictionary(uniqueKeysWithValues: owned.map {
            (TargetPath(bundleID: $0.bundleID, relativePath: $0.relativePath), $0.identity)
        })
        for entry in plan {
            let target = TargetPath(bundleID: entry.bundleID, relativePath: entry.relativePath)
            guard let root = roots[entry.bundleID] else {
                if diagnosing {
                    restoreTrace(
                        "CONDITION FAIL: no root for planned directory \(entry.bundleID):\(entry.relativePath)"
                    )
                }
                throw WQPatchError.recoveryRequired
            }
            let current = try restoreTraceStep(
                "read planned directory identity \(entry.bundleID):\(entry.relativePath)",
                includeErrorDetails: !diagnosing
            ) {
                try SecurePatchFileSystem.directoryIdentity(
                    relativePath: entry.relativePath,
                    root: root
                )
            }
            let ownedIdentity = ownedByTarget[target]
            if diagnosing {
                restoreTrace(
                    "DIRECTORY IDENTITY: \(entry.bundleID):\(entry.relativePath) " +
                        "preexisting=\(identityDescription(entry.preexistingIdentity)) " +
                        "owned=\(identityDescription(ownedIdentity)) current=\(identityDescription(current))"
                )
            }
            if let priorIdentity = entry.preexistingIdentity {
                guard current == priorIdentity else {
                    if diagnosing {
                        restoreTrace(
                            "CONDITION FAIL: preexisting directory identity mismatch " +
                                "\(entry.bundleID):\(entry.relativePath) expected=\(identityDescription(priorIdentity)) " +
                                "actual=\(identityDescription(current))"
                        )
                    }
                    throw WQPatchError.recoveryRequired
                }
            } else if let createdIdentity = ownedIdentity {
                if current == nil && allowRemovedOwned {
                    if diagnosing {
                        restoreTrace(
                            "DIRECTORY PLAN ACCEPT: owned directory already absent " +
                                "\(entry.bundleID):\(entry.relativePath)"
                        )
                    }
                    continue
                }
                guard current == createdIdentity else {
                    if diagnosing {
                        restoreTrace(
                            "CONDITION FAIL: owned directory identity mismatch " +
                                "\(entry.bundleID):\(entry.relativePath) expected=\(identityDescription(createdIdentity)) " +
                                "actual=\(identityDescription(current))"
                        )
                    }
                    throw WQPatchError.recoveryRequired
                }
            } else {
                guard current == nil else {
                    if diagnosing {
                        restoreTrace(
                            "CONDITION FAIL: unowned directory unexpectedly exists " +
                                "\(entry.bundleID):\(entry.relativePath) actual=\(identityDescription(current))"
                        )
                    }
                    throw WQPatchError.recoveryRequired
                }
            }
        }
        if diagnosing { restoreTrace("VERIFY DIRECTORY PLAN PASS") }
    }

    private static func targetPathSort(_ lhs: TargetPath, _ rhs: TargetPath) -> Bool {
        if lhs.bundleID != rhs.bundleID { return lhs.bundleID < rhs.bundleID }
        let leftDepth = lhs.relativePath.filter { $0 == "/" }.count
        let rightDepth = rhs.relativePath.filter { $0 == "/" }.count
        return leftDepth == rightDepth
            ? lhs.relativePath < rhs.relativePath
            : leftDepth < rightDepth
    }

    private static func verify(_ current: SecurePatchFileSystem.FileSnapshot?, against digest: Data?, absentAllowed: Bool) throws {
        guard let current else {
            if absentAllowed { return }
            throw WQPatchError.targetModified
        }
        guard let digest, WQPatchCodec.digest(current.data) == digest else {
            throw WQPatchError.targetModified
        }
    }

    private static func activeJournal(
        projectID: UUID,
        sourceRuleID: UUID? = nil,
        backupRoot: URL,
        fileManager: FileManager,
        restoreDiagnostics: Bool = false
    ) throws -> Journal? {
        guard let receipt = try validatedActiveReceiptLocked(
            projectID: projectID,
            sourceRuleID: sourceRuleID,
            backupRoot: backupRoot,
            fileManager: fileManager,
            restoreDiagnostics: restoreDiagnostics
        ) else {
            return nil
        }
        return try readJournal(receipt.journalURL)
    }

    private static func journalURL(for journal: Journal, backupRoot: URL) -> URL {
        backupRoot
            .appendingPathComponent(journal.projectID.uuidString, isDirectory: true)
            .appendingPathComponent(journal.transactionID.uuidString, isDirectory: true)
            .appendingPathComponent(journalName)
    }

    private static func writeJournal(_ journal: inout Journal, to url: URL) throws {
        try validateJournalEntryCounts(journal)
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let unsignedData = try encoder.encode(journal)
        guard unsignedData.count <= maximumJournalBytes else {
            throw WQPatchError.journalTooLarge
        }
        if journal.schemaVersion == schemaVersion {
            journal.integrityTag = try journalIntegrityTag(for: journal, key: readJournalIntegrityKey())
        }
        let data = try encoder.encode(journal)
        guard data.count <= maximumJournalBytes else {
            throw WQPatchError.journalTooLarge
        }
        try SecurePatchFileSystem.writeSupportFile(
            data,
            name: url.lastPathComponent,
            directory: url.deletingLastPathComponent(),
            mode: 0o600
        )
    }

    private static func readJournal(_ url: URL) throws -> Journal {
        let data = try SecurePatchFileSystem.readSupportFile(
            name: url.lastPathComponent,
            directory: url.deletingLastPathComponent(),
            maximumBytes: maximumJournalBytes
        ).data
        try validateJournalDataEnvelope(data)
        let journal: Journal
        do {
            journal = try PropertyListDecoder().decode(Journal.self, from: data)
        } catch {
            throw WQPatchError.journalCorrupt
        }
        try validateJournalEntryCounts(journal)
        if journal.schemaVersion == schemaVersion {
            guard let storedTag = journal.integrityTag,
                  storedTag.count == 32,
                  try isValidJournalIntegrityTag(storedTag, for: journal) else {
                throw WQPatchError.journalCorrupt
            }
        } else if journal.schemaVersion > schemaVersion {
            throw WQPatchError.journalStructureInvalid
        }
        return journal
    }

    private static var journalIntegrityKeychainService: String {
#if WQPATCH_TESTING
        return "\(journalIntegrityService).Tests"
#else
        return journalIntegrityService
#endif
    }

    private static func readJournalIntegrityKey() throws -> Data {
#if WQPATCH_TESTING
        if let testJournalKeyStore {
            return try testJournalKeyStore.readKey()
        }
        if let testJournalIntegrityKey {
            return testJournalIntegrityKey
        }
#endif
        return try KeychainWQPatchJournalKeyStore(
            service: journalIntegrityKeychainService
        ).readKey()
    }

    private static func ensureJournalIntegrityKeyExists() throws {
#if WQPATCH_TESTING
        if let testJournalKeyStore {
            _ = try testJournalKeyStore.createKeyIfAbsent()
            return
        }
        if testJournalIntegrityKey != nil { return }
#endif
        _ = try KeychainWQPatchJournalKeyStore(
            service: journalIntegrityKeychainService
        ).createKeyIfAbsent()
    }

    private static func journalIntegrityPayload(_ journal: Journal) throws -> Data {
        var unsignedJournal = journal
        unsignedJournal.integrityTag = nil
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(unsignedJournal)
    }

    private static func journalIntegrityTag(for journal: Journal, key: Data) throws -> Data {
        let payload = try journalIntegrityPayload(journal)
        return Data(HMAC<SHA256>.authenticationCode(
            for: payload,
            using: SymmetricKey(data: key)
        ))
    }

    private static func isValidJournalIntegrityTag(
        _ tag: Data,
        for journal: Journal
    ) throws -> Bool {
        let key = try readJournalIntegrityKey()
        let payload = try journalIntegrityPayload(journal)
        return HMAC<SHA256>.isValidAuthenticationCode(
            tag,
            authenticating: payload,
            using: SymmetricKey(data: key)
        )
    }

    private static func validateJournalDataEnvelope(_ data: Data) throws {
        guard data.count <= maximumJournalBytes else {
            throw WQPatchError.journalTooLarge
        }
        guard data.count >= 40 else { throw WQPatchError.journalCorrupt }
        guard data.starts(with: Data("bplist00".utf8)) else {
            return
        }
        let objectCount: UInt64 = data.withUnsafeBytes { bytes in
            let start = bytes.count - 32 + 8
            var value: UInt64 = 0
            for index in start..<(start + 8) {
                value = (value << 8) | UInt64(bytes[index])
            }
            return value
        }
        guard objectCount > 0, objectCount <= 1_000_000 else {
            throw WQPatchError.journalStructureInvalid
        }
    }

    private static func validateJournalEntryCounts(_ journal: Journal) throws {
        let counts: [Int] = [
            journal.records.count,
            journal.createdDirectories.count,
            journal.restoreAttempts?.count ?? 0,
            journal.bundleIdentifiers?.count ?? 0,
            journal.containerFingerprints?.count ?? 0,
            journal.createdDirectoryTargets?.count ?? 0,
            journal.declaredDirectoryTargets?.count ?? 0,
            journal.directoryPlan?.count ?? 0,
            journal.createdDirectoryIdentities?.count ?? 0
        ]
        guard counts.allSatisfy({ $0 <= maximumJournalEntries }),
              counts.reduce(0, +) <= maximumJournalEntries * 4 else {
            throw WQPatchError.journalStructureInvalid
        }
    }

    private static func writeSupportFile(_ data: Data, name: String, directory: URL, mode: UInt16) throws {
        try SecurePatchFileSystem.writeSupportFile(data, name: name, directory: directory, mode: mode)
    }

    private static func readSupportFile(name: String, directory: URL) throws -> Data {
        try SecurePatchFileSystem.readSupportFile(name: name, directory: directory).data
    }
}

private enum SecurePatchFileSystem {
    struct FileSnapshot: Equatable {
        let data: Data
        let mode: UInt16
    }

    private static let directoryFlags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
    private static let readFlags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW

    static func canonicalRoot(_ url: URL) throws -> URL {
        guard url.isFileURL,
              url.path.hasPrefix("/") else {
            throw WQPatchError.unsafePath
        }
        var suppliedInfo = stat()
        guard url.path.withCString({ lstat($0, &suppliedInfo) }) == 0,
              suppliedInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR),
              let realPath = url.path.withCString({ realpath($0, nil) }) else {
            throw WQPatchError.unsafePath
        }
        defer { free(realPath) }
        let root = URL(fileURLWithPath: String(cString: realPath), isDirectory: true).standardizedFileURL
        let fd = open(root.path, directoryFlags)
        guard fd >= 0 else { throw WQPatchError.unsafePath }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0,
              info.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
            throw WQPatchError.unsafePath
        }
#if os(iOS)
        let components = root.pathComponents
        let applicationMarker = ["private", "var", "mobile", "Containers", "Data", "Application"]
        let isApplicationContainer = components.count == applicationMarker.count + 2
            && Array(components.suffix(applicationMarker.count + 2).dropLast(1).dropFirst()) == applicationMarker
            && UUID(uuidString: components.last ?? "") != nil
        guard isApplicationContainer else {
            throw WQPatchError.unsafePath
        }
#endif
        return root
    }

    static func validateDirectory(_ url: URL) throws {
        let fd = open(url.path, directoryFlags)
        guard fd >= 0 else { throw WQPatchError.recoveryRequired }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0,
              info.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
            throw WQPatchError.recoveryRequired
        }
    }

    static func withTransactionLock<T>(at directory: URL, operation: () throws -> T) throws -> T {
        try validateDirectory(directory)
        let directoryFD = open(directory.path, directoryFlags)
        guard directoryFD >= 0 else { throw WQPatchError.recoveryRequired }
        let lockName = "transactions.lock"
        let lockFD = lockName.withCString {
            openat(directoryFD, $0, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        }
        close(directoryFD)
        guard lockFD >= 0 else { throw WQPatchError.recoveryRequired }
        defer { close(lockFD) }

        var info = stat()
        guard fstat(lockFD, &info) == 0,
              info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
              fchmod(lockFD, 0o600) == 0 else {
            throw WQPatchError.recoveryRequired
        }
        while flock(lockFD, LOCK_EX) != 0 {
            if errno != EINTR { throw WQPatchError.recoveryRequired }
        }
        defer { _ = flock(lockFD, LOCK_UN) }
        return try operation()
    }

    static func fingerprint(_ root: URL) throws -> Data {
        let fd = open(root.path, directoryFlags)
        guard fd >= 0 else { throw WQPatchError.unsafePath }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw WQPatchError.unsafePath }
        return WQPatchCodec.digest(Data("\(root.path)\0\(info.st_dev)\0\(info.st_ino)".utf8))
    }

    static func readFile(
        relativePath: String,
        root: URL,
        allowMissing: Bool
    ) throws -> FileSnapshot? {
        let path = try WQPatchCodec.canonicalRelative(relativePath)
        let parentPath = path.split(separator: "/").dropLast().joined(separator: "/")
        if !parentPath.isEmpty,
           !(try missingDirectories([parentPath], root: root)).isEmpty {
            if allowMissing { return nil }
            throw WQPatchError.applyFailed
        }
        return try withParent(path, root: root, createParents: false) { parent, leaf in
            var info = stat()
            let result = leaf.withCString { fstatat(parent, $0, &info, AT_SYMLINK_NOFOLLOW) }
            if result != 0 {
                if errno == ENOENT && allowMissing { return nil }
                if errno == ENOENT { throw WQPatchError.applyFailed }
                throw WQPatchError.unsafePath
            }
            guard info.st_mode & mode_t(S_IFMT) != mode_t(S_IFLNK) else {
                throw WQPatchError.symbolicLinkUnsupported
            }
            guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG) else {
                throw WQPatchError.unsafePath
            }
            let fd = leaf.withCString { openat(parent, $0, readFlags) }
            guard fd >= 0 else { throw WQPatchError.unsafePath }
            defer { close(fd) }
            var opened = stat()
            guard fstat(fd, &opened) == 0,
                  opened.st_dev == info.st_dev,
                  opened.st_ino == info.st_ino else {
                throw WQPatchError.targetModified
            }
            let data = try readAll(fd)
            var after = stat()
            guard fstat(fd, &after) == 0,
                  after.st_dev == opened.st_dev,
                  after.st_ino == opened.st_ino,
                  after.st_size == opened.st_size,
                  after.st_mtimespec.tv_sec == opened.st_mtimespec.tv_sec,
                  after.st_mtimespec.tv_nsec == opened.st_mtimespec.tv_nsec else {
                throw WQPatchError.targetModified
            }
            return FileSnapshot(data: data, mode: UInt16(opened.st_mode & 0o7777))
        }
    }

    static func digestFile(relativePath: String, root: URL) throws -> Data? {
        try readFile(relativePath: relativePath, root: root, allowMissing: true).map {
            WQPatchCodec.digest($0.data)
        }
    }

    static func atomicReplace(
        _ data: Data,
        relativePath: String,
        root: URL,
        expectedCurrentDigest: Data?,
        expectedAbsent: Bool,
        expectedCurrentMode: UInt16?,
        mode: UInt16
    ) throws {
        let path = try WQPatchCodec.canonicalRelative(relativePath)
        try withParent(path, root: root, createParents: true) { parent, leaf in
            let current = try readAt(parent: parent, leaf: leaf)
            try assertExpected(
                current,
                digest: expectedCurrentDigest,
                absent: expectedAbsent,
                mode: expectedCurrentMode
            )
            let temporary = ".wqpatch-\(UUID().uuidString)"
            let fd = temporary.withCString {
                openat(parent, $0, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode_t(mode))
            }
            guard fd >= 0 else { throw WQPatchError.applyFailed }
            defer { close(fd) }
            do {
                try writeAll(data, fd: fd)
                guard fchmod(fd, mode_t(mode)) == 0, fsync(fd) == 0 else {
                    throw WQPatchError.applyFailed
                }
                let latest = try readAt(parent: parent, leaf: leaf)
                try assertExpected(
                    latest,
                    digest: expectedCurrentDigest,
                    absent: expectedAbsent,
                    mode: expectedCurrentMode
                )
                let renamed = temporary.withCString { temporaryName in
                    leaf.withCString { leafName in renameat(parent, temporaryName, parent, leafName) }
                }
                guard renamed == 0 else { throw WQPatchError.applyFailed }
                guard fsync(parent) == 0 || errno == EINVAL else { throw WQPatchError.applyFailed }
            } catch {
                _ = temporary.withCString { unlinkat(parent, $0, 0) }
                throw error
            }
        }
    }

    static func removeFile(
        relativePath: String,
        root: URL,
        expectedDigest: Data,
        expectedMode: UInt16
    ) throws {
        let path = try WQPatchCodec.canonicalRelative(relativePath)
        try withParent(path, root: root, createParents: false) { parent, leaf in
            let current = try readAt(parent: parent, leaf: leaf)
            guard let current,
                  WQPatchCodec.digest(current.data) == expectedDigest,
                  current.mode == expectedMode else {
                throw WQPatchError.targetModified
            }
            let status = leaf.withCString { unlinkat(parent, $0, 0) }
            guard status == 0, fsync(parent) == 0 || errno == EINVAL else {
                throw WQPatchError.applyFailed
            }
        }
    }

    static func writeSupportFile(_ data: Data, name: String, directory: URL, mode: UInt16) throws {
        guard isSafeSupportName(name) else { throw WQPatchError.recoveryRequired }
        let directoryFD = open(directory.path, directoryFlags)
        guard directoryFD >= 0 else { throw WQPatchError.recoveryRequired }
        defer { close(directoryFD) }

        let temporary = ".wqpatch-\(UUID().uuidString)"
        let fd = temporary.withCString {
            openat(directoryFD, $0, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode_t(mode))
        }
        guard fd >= 0 else { throw WQPatchError.recoveryRequired }
        defer { close(fd) }

        do {
            try writeAll(data, fd: fd)
            try protectTemporaryFile(named: temporary, directory: directory)
            guard fchmod(fd, mode_t(mode)) == 0, fsync(fd) == 0 else {
                throw WQPatchError.recoveryRequired
            }
            let result = temporary.withCString { temporaryName in
                name.withCString { namePointer in
                    renameat(directoryFD, temporaryName, directoryFD, namePointer)
                }
            }
            guard result == 0, fsync(directoryFD) == 0 || errno == EINVAL else {
                throw WQPatchError.recoveryRequired
            }
            let verified = try readSupportFile(name: name, directory: directory)
            guard verified.data == data, verified.mode == mode else {
                throw WQPatchError.recoveryRequired
            }
        } catch {
            _ = temporary.withCString { unlinkat(directoryFD, $0, 0) }
            throw error
        }
    }

    static func createSupportFileIfAbsent(
        _ data: Data,
        name: String,
        directory: URL,
        mode: UInt16
    ) throws -> Bool {
        guard isSafeSupportName(name) else { throw WQPatchError.cannotCreate }
        let directoryFD = open(directory.path, directoryFlags)
        guard directoryFD >= 0 else { throw WQPatchError.cannotCreate }
        defer { close(directoryFD) }

        let temporary = ".wqpatch-\(UUID().uuidString)"
        let fd = temporary.withCString {
            openat(directoryFD, $0, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode_t(mode))
        }
        guard fd >= 0 else { throw WQPatchError.cannotCreate }
        defer { close(fd) }
        do {
            try writeAll(data, fd: fd)
            try protectTemporaryFile(named: temporary, directory: directory)
            guard fchmod(fd, mode_t(mode)) == 0, fsync(fd) == 0 else {
                throw WQPatchError.cannotCreate
            }
            let result = temporary.withCString { temporaryName in
                name.withCString { namePointer in
                    linkat(directoryFD, temporaryName, directoryFD, namePointer, 0)
                }
            }
            if result != 0 {
                let linkError = errno
                _ = temporary.withCString { unlinkat(directoryFD, $0, 0) }
                if linkError == EEXIST { return false }
                throw WQPatchError.cannotCreate
            }
            _ = temporary.withCString { unlinkat(directoryFD, $0, 0) }
            guard fsync(directoryFD) == 0 || errno == EINVAL else {
                throw WQPatchError.cannotCreate
            }
            let verified = try readSupportFile(name: name, directory: directory)
            guard verified.data == data, verified.mode == mode else {
                throw WQPatchError.cannotCreate
            }
            return true
        } catch {
            _ = temporary.withCString { unlinkat(directoryFD, $0, 0) }
            throw error
        }
    }

    private static func traceSupportFileRead(_ message: @autoclosure () -> String) {
#if WQPATCH_TESTING
        FileHandle.standardError.write(Data("SUPPORT FILE READ: \(message())\n".utf8))
#endif
    }

    static func readSupportFile(
        name: String,
        directory: URL,
        maximumBytes: Int? = nil
    ) throws -> FileSnapshot {
        guard isSafeSupportName(name) else {
            traceSupportFileRead("file=\(name) check=safe-name failed")
            throw WQPatchError.recoveryRequired
        }

        let directoryFD = open(directory.path, directoryFlags)
#if WQPATCH_TESTING
        let directoryOpenErrno = errno
        if directoryFD < 0 {
            traceSupportFileRead("file=\(name) operation=open(directory.path) errno=\(directoryOpenErrno)")
        } else {
            traceSupportFileRead("file=\(name) operation=open(directory.path) passed")
        }
#endif
        guard directoryFD >= 0 else { throw WQPatchError.recoveryRequired }
        defer { close(directoryFD) }

        var info = stat()
#if WQPATCH_TESTING
        var fstatatErrno: Int32 = 0
#endif
        let status = name.withCString { namePointer in
            let result = fstatat(directoryFD, namePointer, &info, AT_SYMLINK_NOFOLLOW)
#if WQPATCH_TESTING
            fstatatErrno = errno
#endif
            return result
        }
#if WQPATCH_TESTING
        if status != 0 {
            traceSupportFileRead("file=\(name) operation=fstatat errno=\(fstatatErrno)")
        } else {
            traceSupportFileRead(
                "file=\(name) operation=fstatat passed device=\(info.st_dev) inode=\(info.st_ino) " +
                    "size=\(info.st_size) mode=\(info.st_mode)"
            )
        }
#endif
        guard status == 0,
              info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG) else {
#if WQPATCH_TESTING
            if status == 0 {
                traceSupportFileRead("file=\(name) check=fstatat-regular-file failed mode=\(info.st_mode)")
            }
#endif
            throw WQPatchError.recoveryRequired
        }

#if WQPATCH_TESTING
        var openatErrno: Int32 = 0
#endif
        let fd = name.withCString { namePointer in
            let result = openat(directoryFD, namePointer, readFlags)
#if WQPATCH_TESTING
            openatErrno = errno
#endif
            return result
        }
#if WQPATCH_TESTING
        if fd < 0 {
            traceSupportFileRead("file=\(name) operation=openat errno=\(openatErrno)")
        } else {
            traceSupportFileRead("file=\(name) operation=openat passed")
        }
#endif
        guard fd >= 0 else { throw WQPatchError.recoveryRequired }
        defer { close(fd) }

        var opened = stat()
        let openedStatus = fstat(fd, &opened)
#if WQPATCH_TESTING
        let openedErrno = errno
        if openedStatus != 0 {
            traceSupportFileRead("file=\(name) operation=fstat(after open) errno=\(openedErrno)")
        }
#endif
        let openedDeviceMatches = opened.st_dev == info.st_dev
        let openedInodeMatches = opened.st_ino == info.st_ino
        let openedSizeIsValid = opened.st_size >= 0
        let openedSizeWithinLimit = maximumBytes.map({ opened.st_size <= off_t($0) }) ?? true
#if WQPATCH_TESTING
        if openedStatus == 0 {
            traceSupportFileRead(
                "file=\(name) check=opened-identity deviceMatches=\(openedDeviceMatches) " +
                    "listedDevice=\(info.st_dev) openedDevice=\(opened.st_dev) " +
                    "inodeMatches=\(openedInodeMatches) listedInode=\(info.st_ino) openedInode=\(opened.st_ino)"
            )
            traceSupportFileRead(
                "file=\(name) check=opened-size nonnegative=\(openedSizeIsValid) withinLimit=\(openedSizeWithinLimit) " +
                    "size=\(opened.st_size) maximum=\(String(describing: maximumBytes))"
            )
        }
#endif
        guard openedStatus == 0,
              openedDeviceMatches,
              openedInodeMatches,
              openedSizeIsValid,
              openedSizeWithinLimit else {
            if maximumBytes != nil && opened.st_size > off_t(maximumBytes ?? 0) {
                throw WQPatchError.journalTooLarge
            }
            throw WQPatchError.recoveryRequired
        }

        traceSupportFileRead("file=\(name) operation=readAll start")
        let data: Data
        do {
            data = try readAll(fd, maximumBytes: maximumBytes, diagnosticFileName: name)
        } catch {
            traceSupportFileRead(
                "file=\(name) operation=readAll failed type=\(String(reflecting: type(of: error))) " +
                    "description=\(String(describing: error))"
            )
            throw error
        }
        traceSupportFileRead("file=\(name) operation=readAll passed bytes=\(data.count)")

        var after = stat()
        let afterStatus = fstat(fd, &after)
#if WQPATCH_TESTING
        let afterErrno = errno
        if afterStatus != 0 {
            traceSupportFileRead("file=\(name) operation=fstat(after read) errno=\(afterErrno)")
        }
#endif
        let afterDeviceMatches = after.st_dev == opened.st_dev
        let afterInodeMatches = after.st_ino == opened.st_ino
        let afterSizeMatches = after.st_size == opened.st_size
        let afterModificationSecondsMatch = after.st_mtimespec.tv_sec == opened.st_mtimespec.tv_sec
        let afterModificationNanosecondsMatch = after.st_mtimespec.tv_nsec == opened.st_mtimespec.tv_nsec
#if WQPATCH_TESTING
        if afterStatus == 0 {
            traceSupportFileRead(
                "file=\(name) check=post-read-identity deviceMatches=\(afterDeviceMatches) " +
                    "openedDevice=\(opened.st_dev) afterDevice=\(after.st_dev) " +
                    "inodeMatches=\(afterInodeMatches) openedInode=\(opened.st_ino) afterInode=\(after.st_ino)"
            )
            traceSupportFileRead(
                "file=\(name) check=post-read-size matches=\(afterSizeMatches) " +
                    "openedSize=\(opened.st_size) afterSize=\(after.st_size)"
            )
            traceSupportFileRead(
                "file=\(name) check=post-read-modification secondsMatch=\(afterModificationSecondsMatch) " +
                    "nanosecondsMatch=\(afterModificationNanosecondsMatch) " +
                    "opened=\(opened.st_mtimespec.tv_sec).\(opened.st_mtimespec.tv_nsec) " +
                    "after=\(after.st_mtimespec.tv_sec).\(after.st_mtimespec.tv_nsec)"
            )
        }
#endif
        guard afterStatus == 0,
              afterDeviceMatches,
              afterInodeMatches,
              afterSizeMatches,
              afterModificationSecondsMatch,
              afterModificationNanosecondsMatch else {
            throw WQPatchError.recoveryRequired
        }
        return FileSnapshot(data: data, mode: UInt16(opened.st_mode & 0o7777))
    }

    static func missingDirectories(_ paths: [String], root: URL) throws -> [String] {
        var missing = Set<String>()
        for rawPath in paths {
            let path = try WQPatchCodec.canonicalRelative(rawPath)
            let parts = path.split(separator: "/").map(String.init)
            let rootFD = open(root.path, directoryFlags)
            guard rootFD >= 0 else { throw WQPatchError.unsafePath }
            var currentFD = rootFD
            var prefix: [String] = []
            var hasMissing = false
            for part in parts {
                prefix.append(part)
                if hasMissing {
                    missing.insert(prefix.joined(separator: "/"))
                    continue
                }
                let next = part.withCString { openat(currentFD, $0, directoryFlags) }
                if next >= 0 {
                    if currentFD != rootFD { close(currentFD) }
                    currentFD = next
                } else if errno == ENOENT {
                    hasMissing = true
                    missing.insert(prefix.joined(separator: "/"))
                } else {
                    if currentFD != rootFD { close(currentFD) }
                    close(rootFD)
                    throw errno == ELOOP ? WQPatchError.symbolicLinkUnsupported : WQPatchError.unsafePath
                }
            }
            if currentFD != rootFD { close(currentFD) }
            close(rootFD)
        }
        return missing.sorted {
            let left = $0.filter { $0 == "/" }.count
            let right = $1.filter { $0 == "/" }.count
            return left == right ? $0 < $1 : left < right
        }
    }

    static func directoryIdentity(
        relativePath: String,
        root: URL
    ) throws -> WQPatchDirectoryIdentity? {
        let path = try WQPatchCodec.canonicalRelative(relativePath)
        guard try missingDirectories([path], root: root).isEmpty else { return nil }
        return try withParent(path, root: root, createParents: false) { parent, leaf in
            var listed = stat()
            let listedStatus = leaf.withCString {
                fstatat(parent, $0, &listed, AT_SYMLINK_NOFOLLOW)
            }
            if listedStatus != 0 {
                if errno == ENOENT { return nil }
                throw WQPatchError.unsafePath
            }
            guard listed.st_mode & mode_t(S_IFMT) != mode_t(S_IFLNK) else {
                throw WQPatchError.symbolicLinkUnsupported
            }
            guard listed.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
                throw WQPatchError.unsafePath
            }
            let fd = leaf.withCString { openat(parent, $0, directoryFlags) }
            guard fd >= 0 else {
                throw errno == ELOOP ? WQPatchError.symbolicLinkUnsupported : WQPatchError.unsafePath
            }
            defer { close(fd) }
            var opened = stat()
            guard fstat(fd, &opened) == 0,
                  opened.st_dev == listed.st_dev,
                  opened.st_ino == listed.st_ino else {
                throw WQPatchError.targetModified
            }
            return WQPatchDirectoryIdentity(
                device: UInt64(opened.st_dev),
                inode: UInt64(opened.st_ino)
            )
        }
    }

    static func createDirectory(
        relativePath: String,
        root: URL,
        afterMkdir: (() throws -> Void)? = nil
    ) throws -> WQPatchDirectoryIdentity {
        let path = try WQPatchCodec.canonicalRelative(relativePath)
        return try withParent(path, root: root, createParents: false) { parent, leaf in
            let made = leaf.withCString { mkdirat(parent, $0, 0o700) }
            guard made == 0 else {
                if errno == EEXIST { throw WQPatchError.targetModified }
                throw WQPatchError.applyFailed
            }
            try afterMkdir?()
            let fd = leaf.withCString { openat(parent, $0, directoryFlags) }
            guard fd >= 0 else {
                throw errno == ELOOP ? WQPatchError.symbolicLinkUnsupported : WQPatchError.recoveryRequired
            }
            defer { close(fd) }
            var info = stat()
            guard fstat(fd, &info) == 0,
                  info.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
                throw WQPatchError.recoveryRequired
            }
            return WQPatchDirectoryIdentity(
                device: UInt64(info.st_dev),
                inode: UInt64(info.st_ino)
            )
        }
    }

    static func directoryExists(relativePath: String, root: URL) throws -> Bool {
        try missingDirectories([relativePath], root: root).isEmpty
    }

    static func validateWritableParents(for paths: [String], root: URL) throws {
        for rawPath in paths {
            let path = try WQPatchCodec.canonicalRelative(rawPath)
            let parentPath = path.split(separator: "/").dropLast().joined(separator: "/")
            let missing = parentPath.isEmpty ? [] : try missingDirectories([parentPath], root: root)
            let existingParent = missing.first.map {
                $0.split(separator: "/").dropLast().joined(separator: "/")
            } ?? parentPath
            let parentFD: Int32
            if existingParent.isEmpty {
                parentFD = open(root.path, directoryFlags)
            } else {
                parentFD = try openDirectory(existingParent, root: root)
            }
            guard parentFD >= 0 else { throw WQPatchError.applyFailed }
            let writable = ".".withCString {
                faccessat(parentFD, $0, W_OK | X_OK, AT_EACCESS)
            } == 0
            close(parentFD)
            guard writable else { throw WQPatchError.applyFailed }
        }
    }

    static func createDirectories(_ paths: [String], root: URL) throws {
        for path in paths {
            let components = try WQPatchCodec.canonicalRelative(path).split(separator: "/").map(String.init)
            var prefix: [String] = []
            for component in components {
                prefix.append(component)
                let currentPath = prefix.joined(separator: "/")
                try withParent(currentPath, root: root, createParents: true) { parent, leaf in
                    let result = leaf.withCString { mkdirat(parent, $0, 0o700) }
                    if result != 0 && errno != EEXIST { throw WQPatchError.applyFailed }
                    let fd = leaf.withCString { openat(parent, $0, directoryFlags) }
                    guard fd >= 0 else { throw WQPatchError.unsafePath }
                    close(fd)
                }
            }
        }
    }

    static func removeEmptyDirectories(
        _ entries: [(path: String, identity: WQPatchDirectoryIdentity)],
        root: URL,
        beforeRemove: ((Int) throws -> Void)? = nil,
        afterQuarantine: ((Int) throws -> Void)? = nil,
        afterRemove: ((Int) throws -> Void)? = nil
    ) throws {
        let canonicalEntries = try entries.map {
            (path: try WQPatchCodec.canonicalRelative($0.path), identity: $0.identity)
        }
        let canonicalPaths = canonicalEntries.map(\.path)
        let pathSet = Set(canonicalPaths)
        guard pathSet.count == canonicalPaths.count else { throw WQPatchError.recoveryRequired }
        let identities = Dictionary(uniqueKeysWithValues: canonicalEntries.map {
            ($0.path, $0.identity)
        })

        for path in canonicalPaths {
            guard let expectedIdentity = identities[path],
                  let currentIdentity = try directoryIdentity(relativePath: path, root: root) else {
                continue
            }
            guard currentIdentity == expectedIdentity else {
                throw WQPatchError.recoveryRequired
            }
            let prefix = path + "/"
            let allowedChildren = Set(canonicalPaths.compactMap { candidate -> String? in
                guard candidate.hasPrefix(prefix) else { return nil }
                let suffix = String(candidate.dropFirst(prefix.count))
                return suffix.contains("/") ? nil : suffix
            })
            for name in try directoryEntryNames(
                path,
                root: root,
                expectedIdentity: expectedIdentity
            ) {
                let childPath = "\(path)/\(name)"
                if let quarantinedChild = canonicalEntries.first(where: { candidate in
                    guard candidate.path.hasPrefix(prefix) else { return false }
                    let suffix = String(candidate.path.dropFirst(prefix.count))
                    return !suffix.contains("/")
                        && quarantineName(for: candidate.identity) == name
                }) {
                    guard try directoryIdentity(
                        relativePath: "\(path)/\(name)",
                        root: root
                    ) == quarantinedChild.identity else {
                        throw WQPatchError.recoveryRequired
                    }
                    continue
                }
                guard allowedChildren.contains(name),
                      pathSet.contains(childPath),
                      let expectedChildIdentity = identities[childPath],
                      try directoryIdentity(relativePath: childPath, root: root) == expectedChildIdentity else {
                    throw WQPatchError.targetModified
                }
            }
        }

        var removedIndex = 0
        for entry in canonicalEntries {
            let path = entry.path
            let components = path.split(separator: "/").map(String.init)
            let parentPath = components.dropLast().joined(separator: "/")
            let leaf = components.last!
            let parentFD = parentPath.isEmpty
                ? open(root.path, directoryFlags)
                : try openDirectory(parentPath, root: root)
            guard parentFD >= 0 else {
                if errno == ENOENT { continue }
                throw errno == ELOOP ? WQPatchError.symbolicLinkUnsupported : WQPatchError.unsafePath
            }
            defer { close(parentFD) }
            let quarantineName = quarantineName(for: entry.identity)
            let currentIdentity = try directoryIdentity(relativePath: path, root: root)
            var quarantinedInfo = stat()
            let quarantineStatus = quarantineName.withCString {
                fstatat(parentFD, $0, &quarantinedInfo, AT_SYMLINK_NOFOLLOW)
            }
            if quarantineStatus == 0 {
                guard currentIdentity == nil,
                      quarantinedInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR),
                      UInt64(quarantinedInfo.st_dev) == entry.identity.device,
                      UInt64(quarantinedInfo.st_ino) == entry.identity.inode else {
                    throw WQPatchError.recoveryRequired
                }
                let quarantineFD = quarantineName.withCString {
                    openat(parentFD, $0, directoryFlags)
                }
                guard quarantineFD >= 0 else { throw WQPatchError.recoveryRequired }
                let names: [String]
                do {
                    names = try directoryEntryNames(
                        directoryFD: quarantineFD,
                        expectedIdentity: entry.identity
                    )
                } catch {
                    close(quarantineFD)
                    throw error
                }
                close(quarantineFD)
                guard names.isEmpty else {
                    guard restoreQuarantinedDirectory(
                        quarantineName,
                        as: leaf,
                        parentFD: parentFD
                    ) else {
                        throw WQPatchError.recoveryRequired
                    }
                    throw WQPatchError.targetModified
                }
                let removed = quarantineName.withCString {
                    unlinkat(parentFD, $0, AT_REMOVEDIR)
                }
                guard removed == 0 else {
                    let removeError = errno
                    if removeError == ENOTEMPTY,
                       restoreQuarantinedDirectory(
                           quarantineName,
                           as: leaf,
                           parentFD: parentFD
                       ) {
                        throw WQPatchError.targetModified
                    }
                    throw WQPatchError.recoveryRequired
                }
                try afterRemove?(removedIndex)
                removedIndex += 1
                continue
            }
            guard errno == ENOENT else { throw WQPatchError.recoveryRequired }
            guard let currentIdentity else { continue }
            guard currentIdentity == entry.identity else {
                throw WQPatchError.recoveryRequired
            }
            guard try directoryEntryNames(
                path,
                root: root,
                expectedIdentity: entry.identity
            ).isEmpty else {
                throw WQPatchError.targetModified
            }
            var listed = stat()
            let listedStatus = leaf.withCString {
                fstatat(parentFD, $0, &listed, AT_SYMLINK_NOFOLLOW)
            }
            if listedStatus != 0 {
                if errno == ENOENT { continue }
                throw WQPatchError.unsafePath
            }
            guard listed.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR),
                  UInt64(listed.st_dev) == entry.identity.device,
                  UInt64(listed.st_ino) == entry.identity.inode else {
                throw WQPatchError.recoveryRequired
            }
            try beforeRemove?(removedIndex)
            let quarantined = leaf.withCString { leafName in
                quarantineName.withCString { quarantine in
                    renameatx_np(parentFD, leafName, parentFD, quarantine, UInt32(RENAME_EXCL))
                }
            }
            guard quarantined == 0 else {
                if errno == ENOENT { continue }
                throw errno == ELOOP ? WQPatchError.symbolicLinkUnsupported : WQPatchError.targetModified
            }
            try afterQuarantine?(removedIndex)
            var movedInfo = stat()
            let movedStatus = quarantineName.withCString {
                fstatat(parentFD, $0, &movedInfo, AT_SYMLINK_NOFOLLOW)
            }
            guard movedStatus == 0,
                  movedInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR),
                  UInt64(movedInfo.st_dev) == entry.identity.device,
                  UInt64(movedInfo.st_ino) == entry.identity.inode else {
                guard restoreQuarantinedDirectory(
                    quarantineName,
                    as: leaf,
                    parentFD: parentFD
                ) else {
                    throw WQPatchError.recoveryRequired
                }
                throw WQPatchError.recoveryRequired
            }
            let quarantineFD = quarantineName.withCString {
                openat(parentFD, $0, directoryFlags)
            }
            guard quarantineFD >= 0 else {
                guard restoreQuarantinedDirectory(
                    quarantineName,
                    as: leaf,
                    parentFD: parentFD
                ) else {
                    throw WQPatchError.recoveryRequired
                }
                throw WQPatchError.recoveryRequired
            }
            let names: [String]
            do {
                names = try directoryEntryNames(
                    directoryFD: quarantineFD,
                    expectedIdentity: entry.identity
                )
            } catch {
                close(quarantineFD)
                guard restoreQuarantinedDirectory(
                    quarantineName,
                    as: leaf,
                    parentFD: parentFD
                ) else {
                    throw WQPatchError.recoveryRequired
                }
                throw error
            }
            close(quarantineFD)
            guard names.isEmpty else {
                guard restoreQuarantinedDirectory(
                    quarantineName,
                    as: leaf,
                    parentFD: parentFD
                ) else {
                    throw WQPatchError.recoveryRequired
                }
                throw WQPatchError.targetModified
            }
            let removed = quarantineName.withCString {
                unlinkat(parentFD, $0, AT_REMOVEDIR)
            }
            guard removed == 0 else {
                let removeError = errno
                guard restoreQuarantinedDirectory(
                    quarantineName,
                    as: leaf,
                    parentFD: parentFD
                ) else {
                    throw WQPatchError.recoveryRequired
                }
                if removeError == ENOENT { continue }
                throw removeError == ENOTEMPTY
                    ? WQPatchError.targetModified
                    : WQPatchError.recoveryRequired
            }
            try afterRemove?(removedIndex)
            removedIndex += 1
        }
    }

    private static func directoryEntryNames(
        _ relativePath: String,
        root: URL,
        expectedIdentity: WQPatchDirectoryIdentity
    ) throws -> [String] {
        let directoryFD = try openDirectory(relativePath, root: root)
        defer { close(directoryFD) }
        return try directoryEntryNames(
            directoryFD: directoryFD,
            expectedIdentity: expectedIdentity
        )
    }

    private static func directoryEntryNames(
        directoryFD: Int32,
        expectedIdentity: WQPatchDirectoryIdentity
    ) throws -> [String] {
        var info = stat()
        guard fstat(directoryFD, &info) == 0,
              UInt64(info.st_dev) == expectedIdentity.device,
              UInt64(info.st_ino) == expectedIdentity.inode else {
            throw WQPatchError.recoveryRequired
        }
        let duplicateFD = dup(directoryFD)
        guard duplicateFD >= 0, let directory = fdopendir(duplicateFD) else {
            if duplicateFD >= 0 { close(duplicateFD) }
            throw WQPatchError.applyFailed
        }
        defer { closedir(directory) }
        var names: [String] = []
        while true {
            errno = 0
            guard let entry = readdir(directory) else {
                if errno != 0 { throw WQPatchError.applyFailed }
                return names
            }
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(NAME_MAX) + 1) {
                    String(cString: $0)
                }
            }
            if name != "." && name != ".." { names.append(name) }
        }
    }

    private static func restoreQuarantinedDirectory(
        _ quarantineName: String,
        as originalName: String,
        parentFD: Int32
    ) -> Bool {
        quarantineName.withCString { quarantine in
            originalName.withCString { original in
                renameatx_np(parentFD, quarantine, parentFD, original, UInt32(RENAME_EXCL)) == 0
            }
        }
    }

    private static func quarantineName(for identity: WQPatchDirectoryIdentity) -> String {
        ".wqpatch-remove-\(identity.device)-\(identity.inode)"
    }

    private static func openDirectory(_ relativePath: String, root: URL) throws -> Int32 {
        let components = try WQPatchCodec.canonicalRelative(relativePath).split(separator: "/").map(String.init)
        var fd = open(root.path, directoryFlags)
        guard fd >= 0 else { throw WQPatchError.unsafePath }
        for component in components {
            let next = component.withCString { openat(fd, $0, directoryFlags) }
            guard next >= 0 else {
                close(fd)
                throw errno == ELOOP ? WQPatchError.symbolicLinkUnsupported : WQPatchError.unsafePath
            }
            close(fd)
            fd = next
        }
        return fd
    }

    private static func withParent<T>(
        _ path: String,
        root: URL,
        createParents: Bool,
        _ operation: (Int32, String) throws -> T
    ) throws -> T {
        let components = try WQPatchCodec.canonicalRelative(path).split(separator: "/").map(String.init)
        guard let leaf = components.last else { throw WQPatchError.unsafePath }
        var fd = open(root.path, directoryFlags)
        guard fd >= 0 else { throw WQPatchError.unsafePath }
        do {
            for component in components.dropLast() {
                var next = component.withCString { openat(fd, $0, directoryFlags) }
                if next < 0 && errno == ENOENT && createParents {
                    let made = component.withCString { mkdirat(fd, $0, 0o700) }
                    if made != 0 && errno != EEXIST { throw WQPatchError.applyFailed }
                    next = component.withCString { openat(fd, $0, directoryFlags) }
                }
                guard next >= 0 else {
                    throw errno == ELOOP ? WQPatchError.symbolicLinkUnsupported : WQPatchError.unsafePath
                }
                close(fd)
                fd = next
            }
            let result = try operation(fd, leaf)
            close(fd)
            return result
        } catch {
            close(fd)
            throw error
        }
    }

    private static func readAt(parent: Int32, leaf: String) throws -> FileSnapshot? {
        var info = stat()
        let result = leaf.withCString { fstatat(parent, $0, &info, AT_SYMLINK_NOFOLLOW) }
        if result != 0 {
            if errno == ENOENT { return nil }
            throw WQPatchError.unsafePath
        }
        guard info.st_mode & mode_t(S_IFMT) != mode_t(S_IFLNK) else {
            throw WQPatchError.symbolicLinkUnsupported
        }
        guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG) else { throw WQPatchError.unsafePath }
        let fd = leaf.withCString { openat(parent, $0, readFlags) }
        guard fd >= 0 else { throw WQPatchError.unsafePath }
        defer { close(fd) }
        var opened = stat()
        guard fstat(fd, &opened) == 0,
              opened.st_dev == info.st_dev,
              opened.st_ino == info.st_ino else {
            throw WQPatchError.targetModified
        }
        let data = try readAll(fd)
        var after = stat()
        guard fstat(fd, &after) == 0,
              after.st_dev == opened.st_dev,
              after.st_ino == opened.st_ino,
        after.st_size == opened.st_size,
        after.st_mtimespec.tv_sec == opened.st_mtimespec.tv_sec,
        after.st_mtimespec.tv_nsec == opened.st_mtimespec.tv_nsec else {
            throw WQPatchError.targetModified
        }
        return FileSnapshot(data: data, mode: UInt16(opened.st_mode & 0o7777))
    }

    private static func assertExpected(
        _ current: FileSnapshot?,
        digest: Data?,
        absent: Bool,
        mode: UInt16?
    ) throws {
        if absent {
            guard current == nil else { throw WQPatchError.targetModified }
        } else {
            guard let current,
                  let digest,
                  WQPatchCodec.digest(current.data) == digest,
                  mode == nil || current.mode == mode else {
                throw WQPatchError.targetModified
            }
        }
    }

    private static func readAll(
        _ fd: Int32,
        maximumBytes: Int? = nil,
        diagnosticFileName: String? = nil
    ) throws -> Data {
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1_024)
        while true {
#if WQPATCH_TESTING
            var readErrno: Int32 = 0
#endif
            let count = buffer.withUnsafeMutableBytes { bytes -> Int in
                guard let baseAddress = bytes.baseAddress else { return 0 }
                let result = Darwin.read(fd, baseAddress, bytes.count)
#if WQPATCH_TESTING
                readErrno = errno
#endif
                return result
            }
            if count == 0 { return result }
            if count < 0 {
#if WQPATCH_TESTING
                if let diagnosticFileName {
                    traceSupportFileRead(
                        "file=\(diagnosticFileName) operation=readAll/read errno=\(readErrno) " +
                            "retry=\(readErrno == EINTR)"
                    )
                }
                if readErrno == EINTR { continue }
#else
                if errno == EINTR { continue }
#endif
                throw WQPatchError.applyFailed
            }
            if let maximumBytes {
                guard count <= maximumBytes,
                      result.count <= maximumBytes - count else {
                    throw WQPatchError.journalTooLarge
                }
            }
            result.append(contentsOf: buffer[0..<count])
        }
    }

    private static func writeAll(_ data: Data, fd: Int32) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < rawBuffer.count {
                let count = Darwin.write(fd, base.advanced(by: offset), rawBuffer.count - offset)
                if count < 0 {
                    if errno == EINTR { continue }
                    throw WQPatchError.applyFailed
                }
                guard count > 0 else { throw WQPatchError.applyFailed }
                offset += count
            }
        }
    }

    private static func isSafeSupportName(_ name: String) -> Bool {
        !name.isEmpty
            && name != "."
            && name != ".."
            && !name.hasPrefix(".")
            && !name.contains("/")
            && !name.contains("\\")
            && !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
    }

    private static func protectTemporaryFile(named name: String, directory: URL) throws {
#if os(iOS)
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: directory.appendingPathComponent(name).path
        )
#endif
    }
}

@objc(WQPatchManager)
public final class WQPatchManager: NSObject {
    @objc(createPatchWithBundleIDs:name:author:isPrivate:password:error:)
    public static func createPatch(
        bundleIDs: [String],
        name: String,
        author: String,
        isPrivate: Bool,
        password: String,
        error: NSErrorPointer
    ) -> String? {
        do {
            guard !isPrivate || !password.isEmpty else { throw WQPatchError.invalidPassword }
            let bundles = try bundleIDs.map(WQPatchCodec.canonicalBundle)
            guard !bundles.isEmpty,
                  Set(bundles).count == bundles.count,
                  bundles.allSatisfy({ !$0.hasPrefix("group.") && !$0.hasPrefix("systemgroup.") }) else {
                throw WQPatchError.invalidBundle
            }
            let now = Date()
            let project = WQPatchProject(
                id: UUID(),
                name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                author: author.trimmingCharacters(in: .whitespacesAndNewlines),
                isPrivate: isPrivate,
                createdAt: now,
                updatedAt: now,
                bundleIdentifiers: bundles,
                directories: [],
                rules: []
            )
            try WQPatchCodec.validate(project)
            let documents = try FileManager.default.url(
                for: .documentDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: true
            )
            let patchesRoot = documents.appendingPathComponent("Patches", isDirectory: true)
            return try WQPatchPackageStore.createPackage(
                for: project,
                password: password.isEmpty ? nil : password,
                in: patchesRoot
            ).path
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 1, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    @objc(createPatchWithContainer:bundleID:selectedPaths:name:author:isPrivate:password:error:)
    public static func createPatch(
        container: String,
        bundleID: String,
        selectedPaths: [String],
        name: String,
        author: String,
        isPrivate: Bool,
        password: String,
        error: NSErrorPointer
    ) -> String? {
        createPatch(
            container: container,
            bundleIdentifiers: [bundleID],
            selectedPaths: selectedPaths,
            name: name,
            author: author,
            isPrivate: isPrivate,
            password: password,
            error: error
        )
    }

    @objc(createPatchWithContainer:bundleID:additionalBundleIDs:selectedPaths:name:author:isPrivate:password:error:)
    public static func createPatch(
        container: String,
        bundleID: String,
        additionalBundleIDs: [String],
        selectedPaths: [String],
        name: String,
        author: String,
        isPrivate: Bool,
        password: String,
        error: NSErrorPointer
    ) -> String? {
        createPatch(
            container: container,
            bundleIdentifiers: [bundleID] + additionalBundleIDs,
            selectedPaths: selectedPaths,
            name: name,
            author: author,
            isPrivate: isPrivate,
            password: password,
            error: error
        )
    }

    private static func createPatch(
        container: String,
        bundleIdentifiers: [String],
        selectedPaths: [String],
        name: String,
        author: String,
        isPrivate: Bool,
        password: String,
        error: NSErrorPointer
    ) -> String? {
        do {
            guard !isPrivate || !password.isEmpty else { throw WQPatchError.invalidPassword }
            let bundles = try bundleIdentifiers.map(WQPatchCodec.canonicalBundle)
            guard !bundles.isEmpty,
                  Set(bundles).count == bundles.count,
                  bundles.allSatisfy({ !$0.hasPrefix("group.") && !$0.hasPrefix("systemgroup.") }),
                  let bundle = bundles.first else {
                throw WQPatchError.invalidBundle
            }
            let root = try SecurePatchFileSystem.canonicalRoot(URL(fileURLWithPath: container, isDirectory: true))
            var rules: [WQPatchRule] = []
            var directories: [WQPatchDirectory] = []
            var enumerationFailed = false

            for selected in selectedPaths {
                let sourceURL = URL(fileURLWithPath: selected).standardizedFileURL
                let sourceValues = try sourceURL.resourceValues(
                    forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]
                )
                guard sourceValues.isSymbolicLink != true else { throw WQPatchError.symbolicLinkUnsupported }
                let realSource = sourceURL.resolvingSymlinksInPath().standardizedFileURL
                let relative = try relativePath(of: realSource, below: root)
                if sourceValues.isDirectory == true {
                    guard try SecurePatchFileSystem.missingDirectories([relative], root: root).isEmpty else {
                        throw WQPatchError.invalidProject
                    }
                    directories.append(WQPatchDirectory(id: UUID(), bundleID: bundle, relativePath: try WQPatchCodec.canonicalRelative(relative)))
                    guard let enumerator = FileManager.default.enumerator(
                        at: sourceURL,
                        includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey],
                        options: [],
                        errorHandler: { _, _ in
                            enumerationFailed = true
                            return false
                        }
                    ) else { throw WQPatchError.invalidProject }
                    while let item = enumerator.nextObject() as? URL {
                        let values = try item.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey])
                        guard values.isSymbolicLink != true else {
                            if values.isDirectory == true { enumerator.skipDescendants() }
                            throw WQPatchError.symbolicLinkUnsupported
                        }
                        let realItem = item.resolvingSymlinksInPath().standardizedFileURL
                        let itemRelative = try relativePath(of: realItem, below: root)
                        if values.isDirectory == true {
                            guard try SecurePatchFileSystem.missingDirectories([itemRelative], root: root).isEmpty else {
                                throw WQPatchError.invalidProject
                            }
                            directories.append(WQPatchDirectory(id: UUID(), bundleID: bundle, relativePath: itemRelative))
                        } else if values.isRegularFile == true {
                            guard let snapshot = try SecurePatchFileSystem.readFile(
                                relativePath: itemRelative,
                                root: root,
                                allowMissing: false
                            ) else { throw WQPatchError.invalidProject }
                            rules.append(WQPatchRule(
                                id: UUID(),
                                bundleID: bundle,
                                relativePath: itemRelative,
                                replacementFilename: item.lastPathComponent,
                                replacementData: snapshot.data
                            ))
                        } else {
                            throw WQPatchError.invalidProject
                        }
                    }
                } else if sourceValues.isRegularFile == true {
                    guard let snapshot = try SecurePatchFileSystem.readFile(
                        relativePath: relative,
                        root: root,
                        allowMissing: false
                    ) else { throw WQPatchError.invalidProject }
                    rules.append(WQPatchRule(
                        id: UUID(),
                        bundleID: bundle,
                        relativePath: try WQPatchCodec.canonicalRelative(relative),
                        replacementFilename: sourceURL.lastPathComponent,
                        replacementData: snapshot.data
                    ))
                } else {
                    throw WQPatchError.invalidProject
                }

            }
            guard !enumerationFailed else { throw WQPatchError.invalidProject }
            guard !isPrivate || !password.isEmpty else { throw WQPatchError.invalidPassword }
            let now = Date()
            let project = WQPatchProject(
                id: UUID(),
                name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                author: author.trimmingCharacters(in: .whitespacesAndNewlines),
                isPrivate: isPrivate,
                createdAt: now,
                updatedAt: now,
                bundleIdentifiers: bundles,
                directories: directories,
                rules: rules
            )
            try WQPatchCodec.validate(project)
            let documents = try FileManager.default.url(
                for: .documentDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: true
            )
            let patchesRoot = documents.appendingPathComponent("Patches", isDirectory: true)
            let packageURL = try WQPatchPackageStore.createPackage(
                for: project,
                password: password.isEmpty ? nil : password,
                in: patchesRoot
            )
            return packageURL.path
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 1, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    private static func relativePath(of target: URL, below root: URL) throws -> String {
        let rootComponents = root.standardizedFileURL.pathComponents
        let targetComponents = target.standardizedFileURL.pathComponents
        guard targetComponents.count > rootComponents.count,
              Array(targetComponents.prefix(rootComponents.count)) == rootComponents else {
            throw WQPatchError.unsafePath
        }
        return try WQPatchCodec.canonicalRelative(
            targetComponents.dropFirst(rootComponents.count).joined(separator: "/")
        )
    }

    @objc(applyPatchWithPath:container:bundleID:password:error:)
    public static func applyPatch(
        path: String,
        container: String,
        bundleID: String,
        password: String,
        error: NSErrorPointer
    ) -> Bool {
        do {
            let data = try currentPackageData(at: URL(fileURLWithPath: path), password: password)
            let project = try WQPatchCodec.decode(data, password: password.isEmpty ? nil : password)
            let bundle = try WQPatchCodec.canonicalBundle(bundleID)
            guard project.allBundleIdentifiers.count == 1 else {
                throw WQPatchError.multipleBundlesUnsupported
            }
            guard project.allBundleIdentifiers.first == bundle else {
                throw WQPatchError.invalidBundle
            }
            let backupRoot = try patchBackupRoot()
            _ = try WQPatchTransaction.apply(
                project: project,
                containerRoot: URL(fileURLWithPath: container, isDirectory: true),
                backupRoot: backupRoot
            )
            return true
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 2, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    @objc(applyPatchWithPath:containers:password:error:)
    public static func applyPatch(
        path: String,
        containers: [String: String],
        password: String,
        error: NSErrorPointer
    ) -> Bool {
        do {
            let data = try currentPackageData(at: URL(fileURLWithPath: path), password: password)
            let project = try WQPatchCodec.decode(data, password: password.isEmpty ? nil : password)
            let roots = containers.mapValues { URL(fileURLWithPath: $0, isDirectory: true) }
            _ = try WQPatchTransaction.apply(
                project: project,
                containerRoots: roots,
                backupRoot: patchBackupRoot()
            )
            return true
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 2, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    @objc(restorePatchWithPath:container:password:error:)
    public static func restorePatch(
        path: String,
        container: String,
        password: String,
        error: NSErrorPointer
    ) -> Bool {
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe)
            let project = try WQPatchCodec.decode(data, password: password.isEmpty ? nil : password)
            guard project.allBundleIdentifiers.count == 1,
                  let bundleID = project.allBundleIdentifiers.first else {
                throw WQPatchError.multipleBundlesUnsupported
            }
            return restorePatch(
                path: path,
                containers: [bundleID: container],
                password: password,
                error: error
            )
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 3, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    @objc(restorePatchWithPath:containers:password:error:)
    public static func restorePatch(
        path: String,
        containers: [String: String],
        password: String,
        error: NSErrorPointer
    ) -> Bool {
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe)
            let project = try WQPatchCodec.decode(data, password: password.isEmpty ? nil : password)
            let backupRoots = [try patchBackupRoot(), try legacyPatchBackupRoot()]
            var backupRoot: URL?
            for root in backupRoots {
                if try WQPatchTransaction.validatedActiveReceipt(
                    projectID: project.id,
                    backupRoot: root
                ) != nil {
                    backupRoot = root
                    break
                }
                if try WQPatchTransaction.hasActiveTransaction(
                    projectID: project.id,
                    backupRoot: root
                ) {
                    throw WQPatchError.restoreRulesIndividually
                }
            }
            guard let backupRoot else {
                throw WQPatchError.restoreFailed
            }
            let targetRoots = containers.mapValues { URL(fileURLWithPath: $0, isDirectory: true) }
            try WQPatchTransaction.restore(
                projectID: project.id,
                containerRoots: targetRoots,
                backupRoot: backupRoot
            )
            return true
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 3, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    @objc(bundleIdentifiersForPatchWithPath:password:error:)
    public static func bundleIdentifiers(
        path: String,
        password: String,
        error: NSErrorPointer
    ) -> [String]? {
        do {
            let data = try currentPackageData(at: URL(fileURLWithPath: path), password: password)
            let project = try WQPatchCodec.decode(data, password: password.isEmpty ? nil : password)
            return project.allBundleIdentifiers
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 8, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    @objc(patchRulesWithPath:password:error:)
    public static func patchRules(
        path: String,
        password: String,
        error: NSErrorPointer
    ) -> [[String: Any]]? {
        do {
            let project = try projectForRuleOperations(path: path, password: password)
            let backupRoots = [try patchBackupRoot(), try legacyPatchBackupRoot()]
            var items = project.rules.map { rule in
                var operationState = "ready"
                var transactionID: String?
                var operationError: String?
                do {
                    for backupRoot in backupRoots {
                        guard let status = try WQPatchTransaction.activeRuleStatus(
                            projectID: project.id,
                            ruleID: rule.id,
                            bundleID: rule.bundleID,
                            relativePath: rule.relativePath,
                            backupRoot: backupRoot,
                            fileManager: .default
                        ) else {
                            continue
                        }
                        guard transactionID == nil else { throw WQPatchError.recoveryRequired }
                        operationState = status.status == "applied" ? "restore_available" : "recovery_required"
                        transactionID = status.transactionID
                    }
                } catch let caughtError {
                    operationState = "recovery_required"
                    operationError = caughtError.localizedDescription
                }
                var item: [String: Any] = [
                    "ruleID": rule.id.uuidString,
                    "bundleID": rule.bundleID,
                    "relativePath": rule.relativePath,
                    "filename": rule.replacementFilename,
                    "byteCount": rule.replacementData.count,
                    "operationState": operationState
                ]
                if let transactionID {
                    item["transactionID"] = transactionID
                }
                if let operationError {
                    item["operationError"] = operationError
                }
                return item
            }
            let currentRuleIDs = Set(items.compactMap { $0["ruleID"] as? String })
            var journalOnlyRules: [String: [[String: Any]]] = [:]
            let inventory = try WQPatchTransaction.backupInventory(
                projectID: project.id,
                projectName: project.name,
                packagePath: path,
                backupRoots: backupRoots
            )
            for transaction in inventory {
                guard transaction["integrity"] as? String == "valid",
                      let status = transaction["status"] as? String,
                      ["prepared", "applying", "applied", "restoring"].contains(status),
                      let sourceRuleID = transaction["sourceRuleID"] as? String,
                      let transactionID = transaction["transactionID"] as? String,
                      let contents = transaction["contents"] as? [[String: Any]] else {
                    continue
                }
                for content in contents {
                    guard let ruleID = content["ruleID"] as? String,
                          ruleID == sourceRuleID,
                          !currentRuleIDs.contains(ruleID),
                          let bundleID = content["bundleID"] as? String,
                          let relativePath = content["path"] as? String else {
                        continue
                    }
                    var item: [String: Any] = [
                        "ruleID": ruleID,
                        "bundleID": bundleID,
                        "relativePath": relativePath,
                        "filename": URL(fileURLWithPath: relativePath).lastPathComponent,
                        "operationState": status == "applied" ? "restore_available" : "recovery_required",
                        "restoreOnly": true,
                        "transactionID": transactionID
                    ]
                    if status != "applied" {
                        item["operationError"] = "The saved rule transaction is incomplete."
                    }
                    journalOnlyRules[ruleID, default: []].append(item)
                }
            }
            for receipts in journalOnlyRules.values {
                if receipts.count == 1, let receipt = receipts.first {
                    items.append(receipt)
                } else if let first = receipts.first {
                    var ambiguous = first
                    ambiguous["operationState"] = "recovery_required"
                    ambiguous["operationError"] = "Multiple active journals claim this patch rule."
                    items.append(ambiguous)
                }
            }
            return items.sorted {
                ($0["relativePath"] as? String ?? "")
                    .localizedCaseInsensitiveCompare($1["relativePath"] as? String ?? "") == .orderedAscending
            }
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 11, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    @objc(applyPatchRuleWithPath:ruleID:bundleID:container:password:error:)
    public static func applyPatchRule(
        path: String,
        ruleID: String,
        bundleID: String,
        container: String,
        password: String,
        error: NSErrorPointer
    ) -> Bool {
        do {
            let project = try projectForRuleOperations(path: path, password: password)
            guard let ruleUUID = UUID(uuidString: ruleID),
                  let rule = project.rules.first(where: { $0.id == ruleUUID }),
                  try WQPatchCodec.canonicalBundle(bundleID) == rule.bundleID else {
                throw WQPatchError.invalidBundle
            }
            let backupRoots = [try patchBackupRoot(), try legacyPatchBackupRoot()]
            for backupRoot in backupRoots {
                if try WQPatchTransaction.validatedActiveReceipt(
                    projectID: project.id,
                    backupRoot: backupRoot
                ) != nil {
                    throw WQPatchError.projectAlreadyApplied
                }
                if try WQPatchTransaction.activeRuleReceipt(
                    projectID: project.id,
                    ruleID: rule.id,
                    bundleID: rule.bundleID,
                    relativePath: rule.relativePath,
                    backupRoot: backupRoot,
                    fileManager: .default
                ) != nil {
                    throw WQPatchError.projectAlreadyApplied
                }
            }
            if try WQPatchTransaction.hasActiveTransaction(
                projectID: project.id,
                backupRoot: backupRoots[1]
            ) {
                throw WQPatchError.projectAlreadyApplied
            }
            _ = try WQPatchTransaction.applyRule(
                project: project,
                ruleID: rule.id,
                containerRoot: URL(fileURLWithPath: container, isDirectory: true),
                backupRoot: backupRoots[0]
            )
            return true
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 12, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    @objc(restorePatchRuleWithPath:ruleID:bundleID:container:password:error:)
    public static func restorePatchRule(
        path: String,
        ruleID: String,
        bundleID: String,
        container: String,
        password: String,
        error: NSErrorPointer
    ) -> Bool {
        do {
            let project = try projectForRuleOperations(path: path, password: password)
            guard let ruleUUID = UUID(uuidString: ruleID),
                  try WQPatchCodec.canonicalBundle(bundleID) == bundleID else {
                throw WQPatchError.invalidBundle
            }
            let backupRoots = [try patchBackupRoot(), try legacyPatchBackupRoot()]
            var backupRoot: URL?
            var targetBundleID: String?
            var relativePath: String?
            if let rule = project.rules.first(where: { $0.id == ruleUUID }) {
                guard rule.bundleID == bundleID else { throw WQPatchError.invalidBundle }
                targetBundleID = rule.bundleID
                relativePath = rule.relativePath
            }
            for candidate in backupRoots {
                if let details = try WQPatchTransaction.activeRuleDetails(
                    projectID: project.id,
                    ruleID: ruleUUID,
                    backupRoot: candidate,
                    fileManager: .default
                ) {
                    guard backupRoot == nil else { throw WQPatchError.recoveryRequired }
                    guard details.bundleID == bundleID,
                          targetBundleID == nil || targetBundleID == details.bundleID,
                          relativePath == nil || relativePath == details.relativePath else {
                        throw WQPatchError.recoveryRequired
                    }
                    backupRoot = candidate
                    targetBundleID = details.bundleID
                    relativePath = details.relativePath
                }
            }
            guard let backupRoot, let targetBundleID, let relativePath else {
                throw WQPatchError.restoreFailed
            }
            try WQPatchTransaction.restoreRule(
                projectID: project.id,
                ruleID: ruleUUID,
                bundleID: targetBundleID,
                relativePath: relativePath,
                containerRoot: URL(fileURLWithPath: container, isDirectory: true),
                backupRoot: backupRoot
            )
            return true
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 13, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    private static func projectForRuleOperations(path: String, password: String) throws -> WQPatchProject {
        let packageURL = URL(fileURLWithPath: path)
        let packageData = try readRegularPackage(at: packageURL)
        let summary = try WQPatchCodec.inspect(packageData)
        if summary.isPasswordProtected {
            guard try WQPatchWorkspaceStore.workspaceURL(
                projectID: summary.packageID,
                in: packageURL.deletingLastPathComponent()
            ) != nil else {
                throw WQPatchError.privateWorkspaceUnavailable
            }
        }
        let data = try currentPackageData(at: packageURL, password: password)
        return try WQPatchCodec.decode(
            data,
            password: summary.isPasswordProtected ? password : nil
        )
    }

    private static func patchBackupRoot() throws -> URL {
        try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        .appendingPathComponent("WQFiles", isDirectory: true)
        .appendingPathComponent("PatchBackups", isDirectory: true)
    }

    private static func legacyPatchBackupRoot() throws -> URL {
        try FileManager.default.url(
            for: .documentDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        .appendingPathComponent("PatchBackups", isDirectory: true)
    }

    @objc public static func inspectPatch(path: String) -> [String: Any]? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe),
              let summary = try? WQPatchCodec.inspect(data) else { return nil }
        var result: [String: Any] = [
            "packageID": summary.packageID.uuidString,
            "schemaVersion": summary.schemaVersion,
            "isPasswordProtected": summary.isPasswordProtected
        ]
        if !summary.isPasswordProtected,
           let project = try? WQPatchCodec.decode(data) {
            result["name"] = project.name
            result["bundleIdentifiers"] = project.allBundleIdentifiers
        }
        return result
    }

    @objc(installationStatusWithPath:container:password:error:)
    public static func installationStatus(
        path: String,
        container: String,
        password: String,
        error: NSErrorPointer
    ) -> NSDictionary? {
        do {
            let packageData = try currentPackageData(at: URL(fileURLWithPath: path), password: password)
            let project = try WQPatchCodec.decode(
                packageData,
                password: password.isEmpty ? nil : password
            )
            guard project.allBundleIdentifiers.count == 1,
                  let bundleID = project.allBundleIdentifiers.first else {
                throw WQPatchError.multipleBundlesUnsupported
            }
            return installationStatus(
                path: path,
                containers: [bundleID: container],
                password: password,
                error: error
            )
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 5, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    @objc(installationStatusWithPath:containers:password:error:)
    public static func installationStatus(
        path: String,
        containers: [String: String],
        password: String,
        error: NSErrorPointer
    ) -> NSDictionary? {
        do {
            let packageURL = URL(fileURLWithPath: path)
            let packageData = try currentPackageData(at: packageURL, password: password)
            let project = try WQPatchCodec.decode(
                packageData,
                password: password.isEmpty ? nil : password
            )
            let roots = containers.mapValues { URL(fileURLWithPath: $0, isDirectory: true) }
            let report = try WQPatchTransaction.inspectInstallation(
                project: project,
                containerRoots: roots,
                backupRoots: [try patchBackupRoot(), try legacyPatchBackupRoot()]
            )
            return report as NSDictionary
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 5, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    @objc(workspacePathForPatchPath:)
    public static func workspacePath(forPatchPath path: String) -> String? {
        let packageURL = URL(fileURLWithPath: path)
        guard let data = try? readRegularPackage(at: packageURL),
              let summary = try? WQPatchCodec.inspect(data) else { return nil }
        return try? WQPatchWorkspaceStore.workspaceURL(
            projectID: summary.packageID,
            in: packageURL.deletingLastPathComponent()
        )?.path
    }

    @objc(validatePatchWithPath:password:error:)
    public static func validatePatch(path: String, password: String, error: NSErrorPointer) -> Bool {
        do {
            let url = URL(fileURLWithPath: path)
            let data = try Data(contentsOf: url, options: .mappedIfSafe)
            let project = try WQPatchCodec.decode(data, password: password.isEmpty ? nil : password)
            var workspaceURL: URL?
            if url.pathExtension.lowercased() == "pending" {
                let parent = url.deletingLastPathComponent()
                let alreadyImported = try WQPatchPackageStore.containsPackage(withID: project.id, in: parent)
                guard !alreadyImported else {
                    throw WQPatchError.duplicatePackage
                }
                let base = WQPatchPackageStore.safeFilename(project.name)
                let summary = try WQPatchCodec.inspect(data)
                let destinationExtension = project.isPrivate || summary.isPasswordProtected ? "3105pass" : "3105"
                var destination = parent.appendingPathComponent(base).appendingPathExtension(destinationExtension)
                var suffix = 2
                while FileManager.default.fileExists(atPath: destination.path) {
                    destination = parent.appendingPathComponent("\(base)-\(suffix)").appendingPathExtension(destinationExtension)
                    suffix += 1
                }
                if !project.isPrivate {
                    workspaceURL = try WQPatchWorkspaceStore.create(for: project, patchesRoot: parent)
                }
                do {
                    try FileManager.default.moveItem(at: url, to: destination)
                } catch {
                    if let workspaceURL { try? FileManager.default.removeItem(at: workspaceURL) }
                    throw error
                }
            }
            return true
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 4, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    @objc(importPatchWithSourcePath:error:)
    public static func importPatch(sourcePath: String, error: NSErrorPointer) -> String? {
        do {
            let source = URL(fileURLWithPath: sourcePath)
            let sourceExtension = source.pathExtension.lowercased()
            guard sourceExtension == "3105" || sourceExtension == "3105pass" else {
                throw WQPatchError.unsupportedFormat
            }
            let sourceValues = try source.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard sourceValues.isRegularFile == true, sourceValues.isSymbolicLink != true else {
                throw WQPatchError.unsupportedFormat
            }
            let data = try Data(contentsOf: source, options: .mappedIfSafe)
            try WQPatchCodec.validateImportExtension(data, sourceExtension: sourceExtension)
            let documents = try FileManager.default.url(
                for: .documentDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: true
            )
            let root = documents.appendingPathComponent("Patches", isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            let pending = root.appendingPathComponent(".import-\(UUID().uuidString).pending")
            try data.write(to: pending, options: [.atomic, .completeFileProtection])
            return pending.path
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 5, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    @objc(exportPatchWithPath:password:destinationPath:error:)
    public static func exportPatch(
        path: String,
        password: String,
        destinationPath: String,
        error: NSErrorPointer
    ) -> Bool {
        do {
            let packageURL = URL(fileURLWithPath: path)
            let data = try currentPackageData(at: packageURL, password: password)
            let destinationURL = URL(fileURLWithPath: destinationPath)
            try data.write(to: destinationURL, options: [.atomic, .completeFileProtection])
            return true
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 6, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    @objc(deletePatchWithPath:error:)
    public static func deletePatch(path: String, error: NSErrorPointer) -> Bool {
        do {
            let url = URL(fileURLWithPath: path)
            let documents = try FileManager.default.url(
                for: .documentDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: true
            ).appendingPathComponent("Patches", isDirectory: true).standardizedFileURL
            guard url.deletingLastPathComponent().standardizedFileURL == documents else {
                throw WQPatchError.unsafePath
            }
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true else {
                throw WQPatchError.unsafePath
            }
            let fileManager = FileManager.default
            var workspace: URL?
            if let data = try? readRegularPackage(at: url),
               let summary = try? WQPatchCodec.inspect(data) {
                for backupRoot in [try patchBackupRoot(), try legacyPatchBackupRoot()] {
                    if try WQPatchTransaction.hasActiveTransaction(
                        projectID: summary.packageID,
                        backupRoot: backupRoot,
                        fileManager: fileManager
                    ) {
                        throw WQPatchError.projectAlreadyApplied
                    }
                }
                workspace = try WQPatchWorkspaceStore.workspaceURL(
                    projectID: summary.packageID,
                    in: documents,
                    fileManager: fileManager
                )
            }
            let stagedWorkspace = documents.appendingPathComponent(
                ".delete-workspace-\(UUID().uuidString)",
                isDirectory: true
            )
            if let workspace {
                try fileManager.moveItem(at: workspace, to: stagedWorkspace)
            }
            do {
                try fileManager.removeItem(at: url)
            } catch {
                if let originalWorkspace = workspace {
                    do {
                        try fileManager.moveItem(at: stagedWorkspace, to: originalWorkspace)
                    } catch {
                        throw WQPatchError.recoveryRequired
                    }
                }
                throw error
            }
            if workspace != nil {
                do {
                    try fileManager.removeItem(at: stagedWorkspace)
                } catch {
                    throw WQPatchError.recoveryRequired
                }
            }
            return true
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 7, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    private static func currentPackageData(at url: URL, password: String) throws -> Data {
        let data = try readRegularPackage(at: url)
        let summary = try WQPatchCodec.inspect(data)
        let project = try WQPatchCodec.decode(
            data,
            password: summary.isPasswordProtected ? password : nil
        )
        guard let workspace = try WQPatchWorkspaceStore.workspaceURL(
                projectID: project.id,
                in: url.deletingLastPathComponent()
              ) else {
            return data
        }
        let updated = try WQPatchWorkspaceStore.snapshot(
            baseProject: project,
            workspaceURL: workspace
        )
        return try WQPatchCodec.encode(
            project: updated,
            password: summary.isPasswordProtected ? password : nil
        )
    }

    private static func readRegularPackage(at url: URL) throws -> Data {
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true else {
            throw WQPatchError.unsupportedFormat
        }
        return try Data(contentsOf: url, options: .mappedIfSafe)
    }
}
