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
    case legacyMigrationUnsafe
    case stalePreview
    case unsupportedFormat
    case unsupportedVersion
    case invalidPassword
    case passwordRequired
    case corruptedPackage
    case cryptographicOperationFailed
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
        case .legacyMigrationUnsafe:
            return "The original 3105 transaction could not be adopted safely. Its package, journal, and backups were preserved."
        case .stalePreview:
            return "Patch targets or recovery state changed after preview. Review the updated destinations and confirm again; recovery data is preserved."
        case .unsupportedFormat: return "The file is not a supported 3105 patch."
        case .unsupportedVersion: return "The patch uses an unsupported schema version."
        case .invalidPassword: return "The password is incorrect."
        case .passwordRequired: return "This private patch requires a password."
        case .corruptedPackage: return "The patch package is corrupted."
        case .cryptographicOperationFailed:
            return "A cryptographic operation on this patch could not be completed."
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

struct WQPatchDirectoryIdentity: Codable, Equatable, Hashable {
    let device: UInt64
    let inode: UInt64
}

struct WQPatchFileIdentity: Codable, Equatable, Hashable {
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
            throw WQPatchError.passwordRequired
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
            guard let password, !password.isEmpty else {
                throw WQPatchError.passwordRequired
            }
            guard password.utf8.count <= maximumPasswordBytes,
                  let salt = envelope.kdfSalt,
                  let iterations = envelope.kdfIterations,
                  let wrappedKey = envelope.wrappedContentKey else {
                throw WQPatchError.corruptedPackage
            }
            let wrappingKey = try deriveKey(password: password, salt: salt, iterations: iterations)
            do {
                contentKey = try open(
                    wrappedKey,
                    key: wrappingKey,
                    aad: keyAAD(
                        envelope.packageID,
                        version: envelope.keyAADVersion ?? envelope.schemaVersion
                    )
                )
            } catch {
                throw WQPatchError.invalidPassword
            }
        } else {
            guard let key = envelope.publicContentKey else {
                throw WQPatchError.corruptedPackage
            }
            contentKey = key
        }

        guard contentKey.count == 32,
              digest(contentKey) == envelope.keyFingerprint else {
            throw WQPatchError.corruptedPackage
        }
        let payloadData: Data
        do {
            payloadData = try open(
                envelope.encryptedPayload,
                key: contentKey,
                aad: payloadAAD(envelope.packageID, version: envelope.schemaVersion)
            )
        } catch {
            throw WQPatchError.corruptedPackage
        }
        let payload: WQPatchPayload
        do {
            payload = try PropertyListDecoder().decode(WQPatchPayload.self, from: payloadData)
        } catch {
            throw WQPatchError.corruptedPackage
        }
        guard payload.project.id == envelope.packageID,
              payload.replacementDigests.count == payload.project.rules.count else {
            throw WQPatchError.corruptedPackage
        }
        try validate(payload.project)
        if payload.project.isPrivate {
            guard envelope.schemaVersion >= 3,
                  envelope.isPasswordProtected,
                  envelope.wrappedContentKey != nil,
                  envelope.publicContentKey == nil else {
                throw WQPatchError.corruptedPackage
            }
        }
        for rule in payload.project.rules {
            guard payload.replacementDigests[rule.id.uuidString] == digest(rule.replacementData) else {
                throw WQPatchError.corruptedPackage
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
            throw WQPatchError.corruptedPackage
        }
        guard (1...latestSchemaVersion).contains(envelope.schemaVersion) else {
            throw WQPatchError.unsupportedVersion
        }
        guard envelope.keyFingerprint.count == 32,
              envelope.encryptedPayload.count >= 28 else {
            throw WQPatchError.corruptedPackage
        }
        if envelope.isPasswordProtected {
            guard envelope.publicContentKey == nil,
                  (1...latestSchemaVersion).contains(envelope.keyAADVersion ?? envelope.schemaVersion),
                  envelope.kdfSalt?.count == 16,
                  let iterations = envelope.kdfIterations,
                  (minimumKDFIterations...maximumKDFIterations).contains(iterations),
                  let wrapped = envelope.wrappedContentKey,
                  wrapped.count >= 28 else {
                throw WQPatchError.corruptedPackage
            }
        } else {
            guard envelope.kdfSalt == nil,
                  envelope.kdfIterations == nil,
                  envelope.wrappedContentKey == nil,
                  envelope.publicContentKey?.count == 32 else {
                throw WQPatchError.corruptedPackage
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
        guard status == kCCSuccess else { throw WQPatchError.cryptographicOperationFailed }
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
    static func migrateLegacyPackages(
        from legacyRoot: URL,
        to patchesRoot: URL,
        fileManager: FileManager = .default
    ) throws -> [URL] {
        let legacy = legacyRoot.standardizedFileURL
        let destination = patchesRoot.standardizedFileURL
        guard legacy != destination else { throw WQPatchError.unsafePath }
        var legacyInfo = stat()
        guard legacy.path.withCString({ lstat($0, &legacyInfo) }) == 0 else {
            if errno == ENOENT { return [] }
            throw WQPatchError.unsafePath
        }
        guard legacyInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
            throw WQPatchError.unsafePath
        }
        try SecurePatchFileSystem.validateDirectory(legacy)
        try fileManager.createDirectory(at: destination, withIntermediateDirectories: true)
        try SecurePatchFileSystem.validateDirectory(destination)

        let legacyPackages = try fileManager.contentsOfDirectory(
            at: legacy,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
            options: [.skipsHiddenFiles, .skipsSubdirectoryDescendants]
        )
        let currentPackages = try fileManager.contentsOfDirectory(
            at: destination,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
            options: [.skipsHiddenFiles, .skipsSubdirectoryDescendants]
        )
        var knownPackages: [UUID: Data] = [:]
        for existing in currentPackages where ["3105", "3105pass"].contains(existing.pathExtension.lowercased()) {
            let values = try existing.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true else {
                throw WQPatchError.symbolicLinkUnsupported
            }
            guard let data = try SecurePatchFileSystem.readFile(
                relativePath: existing.lastPathComponent,
                root: destination,
                allowMissing: false
            )?.data else {
                throw WQPatchError.unsupportedFormat
            }
            let summary = try WQPatchCodec.inspect(data)
            if let previous = knownPackages[summary.packageID], previous != data {
                throw WQPatchError.duplicatePackage
            }
            knownPackages[summary.packageID] = data
        }
        var migrated: [URL] = []

        for source in legacyPackages where ["3105", "3105pass"].contains(source.pathExtension.lowercased()) {
            let sourceValues = try source.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard sourceValues.isRegularFile == true, sourceValues.isSymbolicLink != true else {
                throw WQPatchError.symbolicLinkUnsupported
            }
            guard let sourceSnapshot = try SecurePatchFileSystem.readFile(
                relativePath: source.lastPathComponent,
                root: legacy,
                allowMissing: false
            ) else {
                throw WQPatchError.unsupportedFormat
            }
            let summary = try WQPatchCodec.inspect(sourceSnapshot.data)
            try WQPatchCodec.validateImportExtension(
                sourceSnapshot.data,
                sourceExtension: source.pathExtension
            )

            if let existingData = knownPackages[summary.packageID] {
                guard existingData == sourceSnapshot.data else {
                    throw WQPatchError.duplicatePackage
                }
                continue
            }

            let packageExtension = summary.isPasswordProtected ? "3105pass" : "3105"
            let baseName = safeFilename(source.deletingPathExtension().lastPathComponent)
            var suffix = 1
            while true {
                let filename = suffix == 1
                    ? "\(baseName).\(packageExtension)"
                    : "\(baseName)-\(suffix).\(packageExtension)"
                if try SecurePatchFileSystem.createSupportFileIfAbsent(
                    sourceSnapshot.data,
                    name: filename,
                    directory: destination,
                    mode: 0o600
                ) {
                    migrated.append(destination.appendingPathComponent(filename))
                    knownPackages[summary.packageID] = sourceSnapshot.data
                    break
                }
                suffix += 1
            }
        }
        return migrated
    }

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

    private enum RestoreAttemptPersistenceResult {
        case persisted
        case skippedLegacyJournal
        case noActiveJournal
    }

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
        var recoveryDigest: Data? = nil
        var recoveryExisted: Bool? = nil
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

    private struct ApplyPreviewSnapshot: Codable, Equatable {
        let bundleID: String
        let relativePath: String
        let kind: String
        let existed: Bool
        let digest: Data?
        let mode: UInt16?
        let directoryIdentity: WQPatchDirectoryIdentity?

        var key: String { "\(kind)\0\(bundleID)\0\(relativePath)" }
    }

    /// Identity (device/inode) of a real container root at preview time.
    /// Binding it into the receipt means a preview taken on root A cannot be
    /// executed on root B, even if both roots hold identical content and both
    /// merely have the expected iOS container path shape.
    private struct RootSnapshot: Codable, Equatable {
        let bundleID: String
        let identity: WQPatchDirectoryIdentity
    }

    private struct ApplyPreviewReceipt: Codable, Equatable {
        let projectID: UUID
        let projectDigest: Data
        let roots: [RootSnapshot]
        let snapshots: [ApplyPreviewSnapshot]
    }

    private struct RestorePreviewTargetSnapshot: Codable, Equatable {
        let bundleID: String
        let relativePath: String
        let classification: String
        let existed: Bool
        let digest: Data?
        let mode: UInt16?
        let identity: WQPatchFileIdentity?

        var key: String { "\(bundleID)\0\(relativePath)" }
        var fingerprint: String {
            var data = Data()
            for value in [bundleID, relativePath, classification, existed ? "present" : "missing"] {
                data.append(contentsOf: value.utf8)
                data.append(0)
            }
            if let digest { data.append(digest) }
            data.append(0)
            if let mode { data.append(contentsOf: String(mode).utf8) }
            data.append(0)
            if let identity {
                data.append(contentsOf: "\(identity.device):\(identity.inode)".utf8)
            }
            return WQPatchCodec.digest(data).base64EncodedString()
        }
    }

    private struct RestorePreviewBackupSnapshot: Codable, Equatable {
        let name: String
        let size: Int64?
        let digest: Data
        let identity: WQPatchFileIdentity
    }

    private struct RestorePreviewReceipt: Codable, Equatable {
        let projectID: UUID
        let transactionID: UUID
        let transactionDirectoryIdentity: WQPatchDirectoryIdentity
        let journalDigest: Data
        let journalIdentity: WQPatchFileIdentity
        let backups: [RestorePreviewBackupSnapshot]
        let targets: [RestorePreviewTargetSnapshot]
        let roots: [RootSnapshot]
        let allowChangedTargets: Bool
    }

    private struct VerifiedRestoreBackup {
        let snapshot: SecurePatchFileSystem.FileSnapshot
        let digest: Data
    }

    private struct RestorePreviewEvaluation {
        let receipt: RestorePreviewReceipt
        let backupPayloads: [String: VerifiedRestoreBackup]
    }

    private static let restoreBackupCacheLimit = 16 * 1024 * 1024

    private struct LegacyRestoreDirectorySnapshot: Codable, Equatable {
        let bundleID: String
        let relativePath: String
        let identity: WQPatchDirectoryIdentity
    }

    private struct LegacyRestoreJournalSnapshot: Codable, Equatable {
        let transactionID: UUID
        let status: Legacy3105Status
        let digest: Data
        let identity: WQPatchFileIdentity
    }

    private struct LegacyRestorePreviewReceipt: Codable, Equatable {
        let projectID: UUID
        let projectDigest: Data
        let transactionID: UUID
        let legacyRootIdentity: WQPatchDirectoryIdentity
        let legacyProjectDirectoryIdentity: WQPatchDirectoryIdentity
        let transactionDirectoryIdentity: WQPatchDirectoryIdentity
        let journals: [LegacyRestoreJournalSnapshot]
        let backups: [RestorePreviewBackupSnapshot]
        let targets: [RestorePreviewTargetSnapshot]
        let directories: [LegacyRestoreDirectorySnapshot]
        let roots: [RootSnapshot]
        let allowChangedTargets: Bool
    }

    private struct LegacyRestoreReadState {
        let receipt: LegacyRestorePreviewReceipt
        let journal: Legacy3105Journal
        let canAdopt: Bool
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
        var legacySource: Bool? = nil
        var pendingDirectoryTarget: TargetPath?
    }

    private enum Legacy3105Status: String, Codable, Equatable {
        case prepared
        case applied
        case rolledBack
        case restored
    }

    private struct Legacy3105Record: Codable, Equatable {
        let ruleID: UUID
        let bundleID: String
        let relativePath: String
        let containerFingerprint: Data
        let originalExisted: Bool
        let backupFilename: String?
        let originalDigest: Data?
        let replacementDigest: Data
        let appliedFilename: String?
    }

    private struct Legacy3105DirectoryRecord: Codable, Equatable {
        let bundleID: String
        let relativePath: String
        let containerFingerprint: Data
    }

    private struct Legacy3105Journal: Codable, Equatable {
        let schemaVersion: Int
        let transactionID: UUID
        let projectID: UUID
        let createdAt: Date
        var status: Legacy3105Status
        let records: [Legacy3105Record]
        let createdDirectories: [Legacy3105DirectoryRecord]?
    }

    private struct RestoreAttempt: Codable {
        let attemptedAt: Date
        let result: String
    }

    private static let journalName = "journal.plist"
    private static let legacyMigrationStagingPrefix = ".legacy-migration-"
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

    /// Test-only hook invoked inside atomicReplace/removeFile immediately
    /// before the final operation on the destination, so tests can swap the
    /// destination in exactly the window the quarantine pattern must close.
    static var testBeforeFinalReplace: (() throws -> Void)?
    static var testAfterLegacyMigrationJournalWrite: (() -> Void)?
    static var testBeforeUnlinkVerified: ((Int32, String) -> Void)?
    static var testBeforeRestoreQuarantineClone: ((Int32, String, String) -> Void)?
    static var testAfterRestoreQuarantineClone: ((Int32, String, String) -> Void)?
    static var testNextDirectorySyncError: Int32?
    static var testBeforeDirectoryRename: ((Int32, String, String) throws -> Void)?
    static var testAfterDirectoryRename: ((Int32, String, String) throws -> Void)?
    static var testAfterLegacyPreviewFirstRead: (() -> Void)?
    static var testPerformanceObserver: ((String, TimeInterval) -> Void)?
#endif

    private static func recordPerformance(_ phase: String, startedAt: TimeInterval) {
#if WQPATCH_TESTING
        testPerformanceObserver?(phase, ProcessInfo.processInfo.systemUptime - startedAt)
#endif
    }

    static func apply(
        project: WQPatchProject,
        containerRoot: URL,
        backupRoot: URL,
        expectedPreviewToken: String? = nil,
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
            expectedPreviewToken: expectedPreviewToken,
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
        expectedPreviewToken: String? = nil,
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
                expectedPreviewToken: expectedPreviewToken,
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

    private static func applyPreviewSnapshots(
        project: WQPatchProject,
        roots: [String: URL]
    ) throws -> [ApplyPreviewSnapshot] {
        var snapshots: [ApplyPreviewSnapshot] = []
        for target in try requiredDirectories(for: project) {
            guard let root = roots[target.bundleID] else { throw WQPatchError.invalidBundle }
            let identity = try SecurePatchFileSystem.directoryIdentity(
                relativePath: target.relativePath,
                root: root
            )
            snapshots.append(ApplyPreviewSnapshot(
                bundleID: target.bundleID,
                relativePath: target.relativePath,
                kind: "directory",
                existed: identity != nil,
                digest: nil,
                mode: nil,
                directoryIdentity: identity
            ))
        }
        for rule in project.rules {
            guard let root = roots[rule.bundleID] else { throw WQPatchError.invalidBundle }
            try SecurePatchFileSystem.validateWritableParents(for: [rule.relativePath], root: root)
            let current = try SecurePatchFileSystem.readFile(
                relativePath: rule.relativePath,
                root: root,
                allowMissing: true
            )
            snapshots.append(ApplyPreviewSnapshot(
                bundleID: rule.bundleID,
                relativePath: rule.relativePath,
                kind: "file",
                existed: current != nil,
                digest: current.map { WQPatchCodec.digest($0.data) },
                mode: current?.mode,
                directoryIdentity: nil
            ))
        }
        return snapshots
    }

    private static func applyProjectDefinitionDigest(_ project: WQPatchProject) -> Data {
        var data = Data()
        func append(_ value: String) {
            data.append(contentsOf: value.utf8)
            data.append(0)
        }
        append(project.id.uuidString)
        append(project.name)
        append(project.author)
        append(project.isPrivate ? "private" : "public")
        for directory in project.directories.sorted(by: {
            $0.bundleID == $1.bundleID
                ? $0.relativePath < $1.relativePath
                : $0.bundleID < $1.bundleID
        }) {
            append("directory")
            append(directory.bundleID)
            append(directory.relativePath)
        }
        for rule in project.rules {
            append("file")
            append(rule.id.uuidString)
            append(rule.bundleID)
            append(rule.relativePath)
            data.append(WQPatchCodec.digest(rule.replacementData))
        }
        return WQPatchCodec.digest(data)
    }

    // Preview tokens must survive an app restart (a confirmed preview may
    // be executed by a later process), so they are authenticated envelopes,
    // not in-process registrations and not bare serialized receipts.
    //
    // Threat: whoever holds a token could otherwise edit the receipt it
    // carries -- above all flipping allowChangedTargets to fabricate the
    // user's consent to overwrite modified files, or swapping root/target
    // snapshots. The HMAC tag makes any such alteration, or outright
    // forgery, resolve to stalePreview. Integrity of the token still is
    // not consent: consent is the preview this app issued and the user
    // confirmed; the tag only proves the receipt is that preview, intact.
    //
    // The tag reuses the journal integrity key when present. A preview never
    // creates persistent state: before the first journal exists, tokens use
    // a process-local key and therefore become stale when the process exits.
    // Domain separation keeps preview tags distinct from journal tags and
    // Apply, Restore, and legacy-adoption tokens distinct from one another.
    private struct PreviewTokenEnvelope: Codable {
        let version: Int
        let kind: String
        let nonce: UUID
        let issuedAtMilliseconds: Int64
        let receiptData: Data
        let tag: Data
    }

    private struct ConsumedPreviewNonce: Codable {
        let nonce: UUID
        let expiresAtMilliseconds: Int64
    }

    private static let previewTokenLifetime: TimeInterval = 30 * 60
    private static let consumedPreviewNoncesName = "consumed-preview-nonces.plist"
    private static let volatilePreviewTokenKeyLock = NSLock()
    private static var volatilePreviewTokenKey: Data?

    private static func previewTokenAuthenticationKey() throws -> Data {
        do {
            return try readJournalIntegrityKey()
        } catch WQPatchError.journalKeyMissing {
            volatilePreviewTokenKeyLock.lock()
            defer { volatilePreviewTokenKeyLock.unlock() }
            if let volatilePreviewTokenKey { return volatilePreviewTokenKey }
            var key = Data(count: 32)
            let result = key.withUnsafeMutableBytes {
                guard let baseAddress = $0.baseAddress else { return errSecParam }
                return SecRandomCopyBytes(kSecRandomDefault, $0.count, baseAddress)
            }
            guard result == errSecSuccess else {
                throw WQPatchError.journalKeychainFailure(result)
            }
            volatilePreviewTokenKey = key
            return key
        }
    }

    private static func previewTokenPayload(
        kind: String,
        nonce: UUID,
        issuedAtMilliseconds: Int64,
        receiptData: Data
    ) -> Data {
        var payload = Data()
        for value in ["WQPatchPreviewToken.v1", kind, nonce.uuidString] {
            payload.append(contentsOf: value.utf8)
            payload.append(0)
        }
        var issuedAt = issuedAtMilliseconds.bigEndian
        withUnsafeBytes(of: &issuedAt) { payload.append(contentsOf: $0) }
        payload.append(receiptData)
        return payload
    }

    private static func makePreviewToken<Receipt: Codable>(
        kind: String,
        receipt: Receipt
    ) throws -> String {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let receiptData = try encoder.encode(receipt)
        guard receiptData.count <= 256 * 1024 else {
            throw WQPatchError.journalStructureInvalid
        }
        let nonce = UUID()
        let issuedAtMilliseconds = Int64(Date().timeIntervalSince1970 * 1_000)
        let payload = previewTokenPayload(
            kind: kind,
            nonce: nonce,
            issuedAtMilliseconds: issuedAtMilliseconds,
            receiptData: receiptData
        )
        let tag = Data(HMAC<SHA256>.authenticationCode(
            for: payload,
            using: SymmetricKey(data: try previewTokenAuthenticationKey())
        ))
        let envelope = PreviewTokenEnvelope(
            version: 1,
            kind: kind,
            nonce: nonce,
            issuedAtMilliseconds: issuedAtMilliseconds,
            receiptData: receiptData,
            tag: tag
        )
        let data = try encoder.encode(envelope)
        guard data.count <= 512 * 1024 else {
            throw WQPatchError.journalStructureInvalid
        }
        return data.base64EncodedString()
    }

    /// Records a token nonce as consumed so the same token cannot execute
    /// twice, even across processes. The caller must already hold the
    /// transaction lock for backupRoot (applyLocked/restoreLocked do);
    /// this must not re-acquire it. Expired nonces are purged on each use.
    private static func consumePreviewNonce(
        _ nonce: UUID,
        expiresAtMilliseconds: Int64,
        backupRoot: URL
    ) throws {
        var consumed: [ConsumedPreviewNonce] = []
        let nonceFile = backupRoot.appendingPathComponent(consumedPreviewNoncesName)
        if FileManager.default.fileExists(atPath: nonceFile.path) {
            let data = try SecurePatchFileSystem.readSupportFile(
                name: consumedPreviewNoncesName,
                directory: backupRoot,
                maximumBytes: 1024 * 1024
            ).data
            guard let decoded = try? PropertyListDecoder().decode(
                [ConsumedPreviewNonce].self,
                from: data
            ) else {
                throw WQPatchError.recoveryRequired
            }
            consumed = decoded
        }
        let nowMilliseconds = Int64(Date().timeIntervalSince1970 * 1_000)
        consumed.removeAll { $0.expiresAtMilliseconds <= nowMilliseconds }
        guard !consumed.contains(where: { $0.nonce == nonce }) else {
            throw WQPatchError.stalePreview
        }
        consumed.append(ConsumedPreviewNonce(
            nonce: nonce,
            expiresAtMilliseconds: expiresAtMilliseconds
        ))
        // Bound the file; dropping the soonest-to-expire nonces only reopens
        // replay for tokens whose receipt must still match current state
        // exactly and which expire within the token lifetime anyway.
        if consumed.count > 4_096 {
            consumed.sort { $0.expiresAtMilliseconds < $1.expiresAtMilliseconds }
            consumed.removeFirst(consumed.count - 4_096)
        }
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        try SecurePatchFileSystem.writeSupportFile(
            try encoder.encode(consumed),
            name: consumedPreviewNoncesName,
            directory: backupRoot,
            mode: 0o600
        )
    }

    private static func decodePreviewToken<Receipt: Codable>(
        _ token: String,
        kind: String,
        backupRoot: URL,
        consumeNonce: Bool = true
    ) throws -> Receipt {
        guard let data = Data(base64Encoded: token),
              data.count <= 512 * 1024,
              let envelope = try? PropertyListDecoder().decode(
                PreviewTokenEnvelope.self,
                from: data
              ),
              envelope.version == 1,
              envelope.kind == kind,
              envelope.tag.count == 32,
              envelope.receiptData.count <= 256 * 1024 else {
            throw WQPatchError.stalePreview
        }
        let nowMilliseconds = Int64(Date().timeIntervalSince1970 * 1_000)
        // Reject expired tokens and implausibly future-dated ones (small
        // clock skew is tolerated); both need a fresh preview. Bounds are
        // checked before any arithmetic on the untrusted timestamp.
        guard envelope.issuedAtMilliseconds <= nowMilliseconds + 5 * 60 * 1_000,
              envelope.issuedAtMilliseconds
                >= nowMilliseconds - Int64(previewTokenLifetime * 1_000) else {
            throw WQPatchError.stalePreview
        }
        let expiresAtMilliseconds = envelope.issuedAtMilliseconds
            + Int64(previewTokenLifetime * 1_000)
        let key: Data
        do {
            key = try previewTokenAuthenticationKey()
        } catch {
            // Without the app's journal key the token cannot be verified;
            // fail closed as a stale preview rather than trusting it.
            throw WQPatchError.stalePreview
        }
        let payload = previewTokenPayload(
            kind: envelope.kind,
            nonce: envelope.nonce,
            issuedAtMilliseconds: envelope.issuedAtMilliseconds,
            receiptData: envelope.receiptData
        )
        guard HMAC<SHA256>.isValidAuthenticationCode(
            envelope.tag,
            authenticating: payload,
            using: SymmetricKey(data: key)
        ), let receipt = try? PropertyListDecoder().decode(
            Receipt.self,
            from: envelope.receiptData
        ) else {
            throw WQPatchError.stalePreview
        }
        if consumeNonce {
            try consumePreviewNonce(
                envelope.nonce,
                expiresAtMilliseconds: expiresAtMilliseconds,
                backupRoot: backupRoot
            )
        }
        return receipt
    }

    private static func rootSnapshots(_ roots: [String: URL]) throws -> [RootSnapshot] {
        try roots.keys.sorted().map { bundleID in
            guard let root = roots[bundleID] else { throw WQPatchError.invalidBundle }
            return RootSnapshot(
                bundleID: bundleID,
                identity: try SecurePatchFileSystem.directoryIdentity(at: root)
            )
        }
    }

    private static func validateRootSnapshots(
        _ snapshots: [RootSnapshot],
        expectedBundleIDs: [String]
    ) throws {
        let bundleIDs = snapshots.map(\.bundleID)
        guard bundleIDs.count == expectedBundleIDs.count,
              Set(bundleIDs).count == bundleIDs.count,
              Set(bundleIDs) == Set(expectedBundleIDs) else {
            throw WQPatchError.stalePreview
        }
    }

    private static func makeApplyPreviewToken(
        project: WQPatchProject,
        snapshots: [ApplyPreviewSnapshot],
        roots: [String: URL]
    ) throws -> String {
        let receipt = ApplyPreviewReceipt(
            projectID: project.id,
            projectDigest: applyProjectDefinitionDigest(project),
            roots: try rootSnapshots(roots),
            snapshots: snapshots
        )
        return try makePreviewToken(kind: "apply", receipt: receipt)
    }

    private static func decodeApplyPreviewToken(
        _ token: String,
        project: WQPatchProject,
        backupRoot: URL
    ) throws -> ApplyPreviewReceipt {
        let receipt: ApplyPreviewReceipt = try decodePreviewToken(
            token,
            kind: "apply",
            backupRoot: backupRoot
        )
        guard receipt.projectID == project.id,
              receipt.projectDigest == applyProjectDefinitionDigest(project) else {
            throw WQPatchError.stalePreview
        }
        try validateRootSnapshots(receipt.roots, expectedBundleIDs: project.allBundleIdentifiers)
        let keys = receipt.snapshots.map(\.key)
        let expectedCount = try requiredDirectories(for: project).count + project.rules.count
        guard receipt.snapshots.count == expectedCount, Set(keys).count == keys.count else {
            throw WQPatchError.stalePreview
        }
        return receipt
    }

    static func previewApply(
        project: WQPatchProject,
        containerRoots: [String: URL],
        backupRoot: URL,
        fileManager: FileManager = .default
    ) throws -> [[String: Any]] {
        try WQPatchCodec.validate(project)
        guard !project.rules.isEmpty || !project.directories.isEmpty else {
            throw WQPatchError.invalidProject
        }
        let roots = try canonicalRoots(containerRoots, for: project.allBundleIdentifiers)
        var previews: [[String: Any]] = []
        var snapshots: [ApplyPreviewSnapshot] = []

        for target in try requiredDirectories(for: project) {
            var preview: [String: Any] = [
                "bundleID": target.bundleID,
                "relativePath": target.relativePath,
                "kind": "directory"
            ]
            do {
                guard let root = roots[target.bundleID] else { throw WQPatchError.invalidBundle }
                let scopedProject = WQPatchProject(
                    id: project.id,
                    name: project.name,
                    author: project.author,
                    isPrivate: project.isPrivate,
                    createdAt: project.createdAt,
                    updatedAt: project.updatedAt,
                    bundleIdentifiers: [target.bundleID],
                    directories: [WQPatchDirectory(
                        id: UUID(),
                        bundleID: target.bundleID,
                        relativePath: target.relativePath
                    )],
                    rules: []
                )
                try ensureNoActiveTransaction(
                    project: scopedProject,
                    sourceRuleID: nil,
                    backupRoot: backupRoot,
                    fileManager: fileManager
                )
                let exists = try SecurePatchFileSystem.directoryIdentity(
                    relativePath: target.relativePath,
                    root: root
                )
                snapshots.append(ApplyPreviewSnapshot(
                    bundleID: target.bundleID,
                    relativePath: target.relativePath,
                    kind: "directory",
                    existed: exists != nil,
                    digest: nil,
                    mode: nil,
                    directoryIdentity: exists
                ))
                if exists == nil {
                    try SecurePatchFileSystem.validateWritableParents(
                        for: [target.relativePath],
                        root: root
                    )
                }
                preview["classification"] = exists != nil ? "existing_directory" : "new_directory"
            } catch {
                preview["classification"] = "conflict"
                preview["reason"] = error.localizedDescription
            }
            previews.append(preview)
        }

        for rule in project.rules {
            var preview: [String: Any] = [
                "bundleID": rule.bundleID,
                "relativePath": rule.relativePath,
                "filename": rule.replacementFilename,
                "kind": "file"
            ]
            do {
                guard let root = roots[rule.bundleID] else { throw WQPatchError.invalidBundle }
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
                try ensureNoActiveTransaction(
                    project: scopedProject,
                    sourceRuleID: nil,
                    backupRoot: backupRoot,
                    fileManager: fileManager
                )
                try SecurePatchFileSystem.validateWritableParents(
                    for: [rule.relativePath],
                    root: root
                )
                let current = try SecurePatchFileSystem.readFile(
                    relativePath: rule.relativePath,
                    root: root,
                    allowMissing: true
                )
                snapshots.append(ApplyPreviewSnapshot(
                    bundleID: rule.bundleID,
                    relativePath: rule.relativePath,
                    kind: "file",
                    existed: current != nil,
                    digest: current.map { WQPatchCodec.digest($0.data) },
                    mode: current?.mode,
                    directoryIdentity: nil
                ))
                preview["classification"] = current == nil ? "new_file" : "replace_file"
            } catch {
                preview["classification"] = "conflict"
                preview["reason"] = error.localizedDescription
            }
            previews.append(preview)
        }
        guard previews.allSatisfy({ ($0["classification"] as? String) != "conflict" }) else {
            return previews
        }
        let token = try makeApplyPreviewToken(project: project, snapshots: snapshots, roots: roots)
        for index in previews.indices {
            previews[index]["previewToken"] = token
        }
        return previews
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
        expectedPreviewToken: String?,
        sourceRuleID: UUID?,
        beforeWrite: ((Int) throws -> Void)?,
        beforeDirectoryCreate: ((Int) throws -> Void)?,
        afterDirectoryMkdir: ((Int) throws -> Void)?,
        afterDirectoryCreate: ((Int) throws -> Void)?,
        beforeJournalWrite: ((String) throws -> Void)?,
        afterJournalWrite: ((String) throws -> Void)?,
        fileManager: FileManager
    ) throws -> WQPatchTransactionReceipt {
        let totalStartedAt = ProcessInfo.processInfo.systemUptime
        defer { recordPerformance("apply.total", startedAt: totalStartedAt) }
        let preparationStartedAt = totalStartedAt
        let bundleIDs = project.allBundleIdentifiers
        let roots = try canonicalRoots(suppliedRoots, for: bundleIDs)
        let previewReceipt: ApplyPreviewReceipt?
        if let expectedPreviewToken {
            let receipt = try decodeApplyPreviewToken(expectedPreviewToken, project: project, backupRoot: backupRoot)
            guard try receipt.roots == rootSnapshots(roots),
                  try receipt.snapshots == applyPreviewSnapshots(project: project, roots: roots) else {
                throw WQPatchError.stalePreview
            }
            previewReceipt = receipt
        } else {
            previewReceipt = nil
        }
        let expectedSnapshots = Dictionary(
            uniqueKeysWithValues: (previewReceipt?.snapshots ?? []).map { ($0.key, $0) }
        )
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
            let identity = try SecurePatchFileSystem.directoryIdentity(
                relativePath: target.relativePath,
                root: root
            )
            if let expected = expectedSnapshots["directory\0\(target.bundleID)\0\(target.relativePath)"],
               expected.directoryIdentity != identity {
                throw WQPatchError.stalePreview
            }
            return DirectoryPlanEntry(
                bundleID: target.bundleID,
                relativePath: target.relativePath,
                preexistingIdentity: identity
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
        recordPerformance("apply.prepare", startedAt: preparationStartedAt)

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
        let backupStartedAt = ProcessInfo.processInfo.systemUptime
        do {
            for (index, rule) in project.rules.enumerated() {
                guard let root = roots[rule.bundleID] else { throw WQPatchError.invalidBundle }
                let snapshot = try SecurePatchFileSystem.readFile(
                    relativePath: rule.relativePath,
                    root: root,
                    allowMissing: true
                )
                if let expected = expectedSnapshots["file\0\(rule.bundleID)\0\(rule.relativePath)"] {
                    let currentSnapshot = ApplyPreviewSnapshot(
                        bundleID: rule.bundleID,
                        relativePath: rule.relativePath,
                        kind: "file",
                        existed: snapshot != nil,
                        digest: snapshot.map { WQPatchCodec.digest($0.data) },
                        mode: snapshot?.mode,
                        directoryIdentity: nil
                    )
                    guard currentSnapshot == expected else {
                        throw WQPatchError.stalePreview
                    }
                }
                let originalName: String?
                let originalDigest: Data?
                let originalMode: UInt16?
                if let snapshot {
                    originalName = "original-\(index).bin"
                    originalDigest = WQPatchCodec.digest(snapshot.data)
                    originalMode = snapshot.mode
                    try writeSupportFile(
                        snapshot.data,
                        name: originalName!,
                        directory: transactionDirectory,
                        mode: snapshot.mode
                    )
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
        recordPerformance("apply.backup", startedAt: backupStartedAt)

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
            let directoryStartedAt = ProcessInfo.processInfo.systemUptime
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
            recordPerformance("apply.directories", startedAt: directoryStartedAt)
            try verifyDirectoryPlan(journal, roots: roots, allowRemovedOwned: false)
            let replacementStartedAt = ProcessInfo.processInfo.systemUptime
            for (index, record) in records.enumerated() {
                try beforeWrite?(index)
                guard let bundleID = record.bundleID,
                      let root = roots[bundleID] else {
                    throw WQPatchError.invalidBundle
                }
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
            recordPerformance("apply.replace", startedAt: replacementStartedAt)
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
        allowChangedTargets: Bool = false,
        previewToken: String? = nil,
        beforeWrite: ((Int) throws -> Void)? = nil,
        beforeDirectoryRemoval: ((Int) throws -> Void)? = nil,
        afterDirectoryQuarantine: ((Int) throws -> Void)? = nil,
        afterDirectoryRemoval: ((Int) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws {
        let bundleIDs: [String]
        if let previewToken {
            bundleIDs = try restorePreviewReceiptFromToken(
                previewToken,
                projectID: projectID,
                transactionID: transactionID,
                allowChangedTargets: allowChangedTargets,
                backupRoot: backupRoot
            ).roots.map(\.bundleID)
        } else {
            bundleIDs = try restoreTraceStep("resolve bundle ID for single-root Restore") {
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
            allowChangedTargets: allowChangedTargets,
            previewToken: previewToken,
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
        allowChangedTargets: Bool = false,
        previewToken: String? = nil,
        beforeWrite: ((Int) throws -> Void)? = nil,
        beforeDirectoryRemoval: ((Int) throws -> Void)? = nil,
        afterDirectoryQuarantine: ((Int) throws -> Void)? = nil,
        afterDirectoryRemoval: ((Int) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws {
        do {
            try restoreTraceStep("lock backup root and run restoreLocked", includeErrorDetails: false) {
                try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
                    let expectedPreviewReceipt: RestorePreviewReceipt?
                    if let previewToken {
                        restoreTrace(
                            "PREVIEW RECEIPT VALIDATION START: before restoreLocked " +
                                "project=\(projectID) transaction=\(transactionID?.uuidString ?? "from-token")"
                        )
                        let receipt = try restorePreviewReceiptFromToken(
                            previewToken,
                            projectID: projectID,
                            transactionID: transactionID,
                            allowChangedTargets: allowChangedTargets,
                            backupRoot: backupRoot
                        )
                        try validateRootSnapshots(
                            receipt.roots,
                            expectedBundleIDs: Array(containerRoots.keys)
                        )
                        try validateRestorePreviewFiles(receipt, backupRoot: backupRoot)
                        expectedPreviewReceipt = receipt
                    } else {
                        expectedPreviewReceipt = nil
                    }
                    try restoreLocked(
                        projectID: projectID,
                        sourceRuleID: sourceRuleID,
                        transactionID: transactionID,
                        containerRoots: containerRoots,
                        backupRoot: backupRoot,
                        allowChangedTargets: allowChangedTargets,
                        previewToken: previewToken,
                        expectedPreviewReceipt: expectedPreviewReceipt,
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
                case .stalePreview:
                    restoreTrace("FAILED RESTORE ATTEMPT SKIPPED: authenticated preview is stale")
                    throw patchError
                case .journalKeyMissing, .journalKeyAccessDenied, .journalKeychainFailure,
                     .journalCorrupt, .journalTooLarge, .journalStructureInvalid:
                    throw patchError
                default:
                    break
                }
            }
            restoreTrace("STEP START: persist failed Restore attempt")
            do {
                let persistenceResult = try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
                    try recordRestoreAttempt(
                        projectID: projectID,
                        sourceRuleID: sourceRuleID,
                        backupRoot: backupRoot,
                        result: "failed",
                        fileManager: fileManager,
                        restoreDiagnostics: true
                    )
                }
                switch persistenceResult {
                case .persisted:
                    restoreTrace("STEP PASS: persist failed Restore attempt")
                case .skippedLegacyJournal:
                    restoreTrace("STEP SKIP: persist failed Restore attempt (legacy journal is not rewritten)")
                case .noActiveJournal:
                    restoreTrace("STEP SKIP: persist failed Restore attempt (no active journal)")
                }
            } catch {
                restoreTrace("STEP FAIL: persist failed Restore attempt")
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
        allowChangedTargets: Bool,
        previewToken: String?,
        expectedPreviewReceipt: RestorePreviewReceipt?,
        beforeWrite: ((Int) throws -> Void)?,
        beforeDirectoryRemoval: ((Int) throws -> Void)?,
        afterDirectoryQuarantine: ((Int) throws -> Void)?,
        afterDirectoryRemoval: ((Int) throws -> Void)?,
        fileManager: FileManager
    ) throws {
        let totalStartedAt = ProcessInfo.processInfo.systemUptime
        defer { recordPerformance("restore.total", startedAt: totalStartedAt) }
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

        let loadedJournal: Journal?
        do {
            loadedJournal = try restoreLockedStep(
                "validate and load active journal",
                operation: { () throws -> Journal? in
                    try activeJournal(
                        projectID: projectID,
                        sourceRuleID: sourceRuleID,
                        backupRoot: backupRoot,
                        fileManager: fileManager,
                        restoreDiagnostics: true,
                        expectedRestorePreview: expectedPreviewReceipt
                    )
                }
            )
        } catch let error as WQPatchError {
            if let expectedPreviewReceipt {
                switch error {
                case .journalCorrupt, .journalTooLarge, .journalStructureInvalid,
                     .restoreFailed, .recoveryRequired, .targetModified:
                    let journalMatchesPreview = try restorePreviewJournalMatches(
                        expectedPreviewReceipt,
                        backupRoot: backupRoot
                    )
                    if !journalMatchesPreview {
                        throw WQPatchError.stalePreview
                    }
                default:
                    break
                }
            }
            throw error
        }
        guard var journal = loadedJournal else {
            restoreTrace("CONDITION FAIL: active journal not found")
            if let expectedPreviewReceipt {
                let journalMatchesPreview = try restorePreviewJournalMatches(
                    expectedPreviewReceipt,
                    backupRoot: backupRoot
                )
                if !journalMatchesPreview {
                    throw WQPatchError.stalePreview
                }
            }
            throw WQPatchError.restoreFailed
        }
#if WQPATCH_TESTING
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
        let preparationStartedAt = ProcessInfo.processInfo.systemUptime
        let roots = try restoreLockedStep("validate container roots and fingerprints") {
            try rootsForJournal(journal, suppliedRoots: suppliedRoots, restoreDiagnostics: true)
        }
        restoreTrace("ROOTS: \(roots.map { "\($0.key)=\($0.value.path)" })")
        let journalFileURL = journalURL(for: journal, backupRoot: backupRoot)
        let transactionDirectory = journalFileURL.deletingLastPathComponent()
        guard !allowChangedTargets || previewToken != nil else {
            throw WQPatchError.stalePreview
        }
        let previewEvaluation: RestorePreviewEvaluation
        let previewReceipt: RestorePreviewReceipt
        do {
            previewEvaluation = try currentRestorePreviewReceipt(
                projectID: projectID,
                journal: journal,
                journalFileURL: journalFileURL,
                transactionDirectory: transactionDirectory,
                roots: roots,
                allowChangedTargets: allowChangedTargets,
                cacheBackupPayloads: true
            )
            previewReceipt = previewEvaluation.receipt
            if let previewToken {
                let expected = try decodeRestorePreviewToken(
                    previewToken,
                    projectID: projectID,
                    transactionID: journal.transactionID,
                    allowChangedTargets: allowChangedTargets,
                    expectedBundleIDs: try journalBundleIdentifiers(journal),
                    backupRoot: backupRoot
                )
                guard expected == previewReceipt,
                      !expected.targets.contains(where: { $0.classification == "conflict" }),
                      !allowChangedTargets || expected.targets.contains(where: { $0.classification == "modified" }) else {
                    throw WQPatchError.stalePreview
                }
            }
        } catch let error as WQPatchError {
            if previewToken != nil {
                switch error {
                case .journalCorrupt, .journalTooLarge, .journalStructureInvalid,
                     .restoreFailed, .recoveryRequired, .targetModified:
                    throw WQPatchError.stalePreview
                default:
                    break
                }
            }
            throw error
        } catch {
            throw WQPatchError.stalePreview
        }
        // Tokenless Restore never bypasses confirmation: allowChangedTargets
        // without a token already threw stalePreview above, and modified or
        // conflict targets of an applied transaction are blocked here, before
        // any recovery snapshot or journal mutation. Prepared/applying
        // rollback and interrupted-restore recovery are unaffected.
        if previewToken == nil, journal.status == .applied,
           previewReceipt.targets.contains(where: {
               $0.classification == "modified" || $0.classification == "conflict"
           }) {
            throw WQPatchError.targetModified
        }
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
            if previewToken != nil {
                throw WQPatchError.stalePreview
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
                try writeJournal(&journal, to: journalFileURL)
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
            let current: SecurePatchFileSystem.FileSnapshot?
            do {
                current = try restoreLockedStep("read current target \(recordLabel)") {
                    try SecurePatchFileSystem.readFile(
                        relativePath: record.relativePath,
                        root: rootURL,
                        allowMissing: true
                    )
                }
            } catch let patchError as WQPatchError {
                if previewToken != nil, case .targetModified = patchError {
                    throw WQPatchError.stalePreview
                }
                throw patchError
            }
            let currentDigest = current.map { WQPatchCodec.digest($0.data) }
            let replacementMatches = current.map {
                currentDigest == record.replacementDigest
                    && $0.mode == record.replacementMode
            } ?? false
            let originalMatches = record.originalExisted
                && current.map {
                    record.originalDigest == currentDigest
                        && record.originalMode == $0.mode
                } == true
            let alreadyRemoved = !record.originalExisted && current == nil
            let missingOriginal = record.originalExisted && current == nil
            guard let confirmedTarget = previewReceipt.targets.first(where: {
                $0.bundleID == (record.bundleID ?? journal.bundleID)
                    && $0.relativePath == record.relativePath
            }), restoreTargetSnapshot(
                current,
                record: record,
                journal: journal,
                precomputedDigest: currentDigest,
                classification: confirmedTarget.classification
            ) == confirmedTarget else {
                throw WQPatchError.stalePreview
            }
            restoreTrace(
                "TARGET STATE: \(recordLabel) present=\(current != nil) bytes=\(current?.data.count ?? 0) " +
                    "mode=\(current.map { String($0.mode) } ?? "nil") " +
                    "replacementDigestMatches=\(currentDigest == record.replacementDigest) " +
                    "replacementModeMatches=\(current.map { $0.mode == record.replacementMode } ?? false)"
            )
            guard replacementMatches || originalMatches || alreadyRemoved || missingOriginal || allowChangedTargets else {
                restoreTrace("CONDITION FAIL: current target does not match applied replacement \(recordLabel)")
                throw previewToken == nil ? WQPatchError.targetModified : WQPatchError.stalePreview
            }
        }
        recordPerformance("restore.prepare", startedAt: preparationStartedAt)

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
        let snapshotStartedAt = ProcessInfo.processInfo.systemUptime
        for (index, record) in journal.records.enumerated() {
            let recordLabel = "\(record.bundleID ?? journal.bundleID):\(record.relativePath)"
            let rootURL: URL = try restoreLockedStep("resolve recovery snapshot root \(recordLabel)") {
                try root(for: record, journal: journal, roots: roots)
            }
            let current = try restoreLockedStep(
                "read recovery snapshot target \(recordLabel)",
                operation: {
                    try SecurePatchFileSystem.readFile(
                        relativePath: record.relativePath,
                        root: rootURL,
                        allowMissing: true
                    )
                }
            )
            if let current {
                let recoveryName = "current-\(index).bin"
                try restoreLockedStep("save recovery snapshot \(recoveryName)") {
                    try writeSupportFile(current.data, name: recoveryName, directory: recoveryDirectory, mode: current.mode)
                }
                journal.records[index].recoveryFile = recoveryName
                journal.records[index].recoveryMode = current.mode
                journal.records[index].recoveryDigest = WQPatchCodec.digest(current.data)
                journal.records[index].recoveryExisted = true
            } else {
                journal.records[index].recoveryFile = nil
                journal.records[index].recoveryMode = nil
                journal.records[index].recoveryDigest = nil
                journal.records[index].recoveryExisted = false
            }
        }
        recordPerformance("restore.snapshot", startedAt: snapshotStartedAt)
        journal.status = .restoring
        journal.recoveryDirectoryName = recoveryDirectory.lastPathComponent
        try restoreLockedStep("persist restoring journal") {
            try writeJournal(&journal, to: journalFileURL)
        }

        do {
            let replacementStartedAt = ProcessInfo.processInfo.systemUptime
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
                    let cachedBackup = previewEvaluation.backupPayloads[backupName]
                    let original: SecurePatchFileSystem.FileSnapshot
                    if let cachedBackup {
                        original = cachedBackup.snapshot
                    } else {
                        original = try restoreLockedStep("read restore payload \(backupName)") {
                            try SecurePatchFileSystem.readSupportFile(
                                name: backupName,
                                directory: transactionDirectory
                            )
                        }
                    }
                    let originalDigest = cachedBackup?.digest ?? WQPatchCodec.digest(original.data)
                    guard let confirmedBackup = previewReceipt.backups.first(where: { $0.name == backupName }),
                          confirmedBackup.digest == record.originalDigest,
                          original.identity == confirmedBackup.identity,
                          originalDigest == confirmedBackup.digest else {
                        throw WQPatchError.stalePreview
                    }
                    if cachedBackup != nil {
                        let backupStillMatches = try restoreLockedStep(
                            "revalidate cached restore backup \(backupName)"
                        ) {
                            try SecurePatchFileSystem.supportFileMatches(
                                name: backupName,
                                directory: transactionDirectory,
                                snapshot: original
                            )
                        }
                        guard backupStillMatches else { throw WQPatchError.stalePreview }
                    }
                    guard let confirmedTarget = previewReceipt.targets.first(where: {
                        $0.bundleID == (record.bundleID ?? journal.bundleID)
                            && $0.relativePath == record.relativePath
                    }) else {
                        throw WQPatchError.stalePreview
                    }
                    let currentTarget: SecurePatchFileSystem.FileSnapshot?
                    do {
                        currentTarget = try restoreLockedStep("recheck confirmed target \(recordLabel)") {
                            try SecurePatchFileSystem.readFile(
                                relativePath: record.relativePath,
                                root: rootURL,
                                allowMissing: true
                            )
                        }
                    } catch let patchError as WQPatchError {
                        if case .targetModified = patchError { throw WQPatchError.stalePreview }
                        throw patchError
                    }
                    guard restoreTargetSnapshot(
                        currentTarget,
                        record: record,
                        journal: journal,
                        classification: confirmedTarget.classification
                    ) == confirmedTarget else {
                        throw WQPatchError.stalePreview
                    }
                    do {
                        try restoreLockedStep("atomically restore original file \(recordLabel)") {
                            try SecurePatchFileSystem.atomicReplace(
                                original.data,
                                relativePath: record.relativePath,
                                root: rootURL,
                                expectedCurrentDigest: record.recoveryDigest ?? record.replacementDigest,
                                expectedAbsent: record.recoveryExisted == false,
                                expectedCurrentMode: record.recoveryMode ?? record.replacementMode,
                                expectedCurrentIdentity: currentTarget?.identity,
                                mode: record.originalMode ?? 0o600
                            )
                        }
                    } catch let patchError as WQPatchError {
                        if case .targetModified = patchError { throw WQPatchError.stalePreview }
                        throw patchError
                    }
                    let restored = try restoreLockedStep("verify restored file digest \(recordLabel)") {
                        try SecurePatchFileSystem.readFile(
                            relativePath: record.relativePath,
                            root: rootURL,
                            allowMissing: false
                        )
                    }
                    let restoredDigestMatches = restored.map {
                        WQPatchCodec.digest($0.data)
                    } == record.originalDigest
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
                    if record.recoveryExisted != false {
                        guard let confirmedTarget = previewReceipt.targets.first(where: {
                            $0.bundleID == (record.bundleID ?? journal.bundleID)
                                && $0.relativePath == record.relativePath
                        }) else {
                            throw WQPatchError.stalePreview
                        }
                        let currentTarget: SecurePatchFileSystem.FileSnapshot?
                        do {
                            currentTarget = try restoreLockedStep("recheck confirmed target \(recordLabel)") {
                                try SecurePatchFileSystem.readFile(
                                    relativePath: record.relativePath,
                                    root: rootURL,
                                    allowMissing: true
                                )
                            }
                        } catch let patchError as WQPatchError {
                            if case .targetModified = patchError { throw WQPatchError.stalePreview }
                            throw patchError
                        }
                        guard restoreTargetSnapshot(
                            currentTarget,
                            record: record,
                            journal: journal,
                            classification: confirmedTarget.classification
                        ) == confirmedTarget else {
                            throw WQPatchError.stalePreview
                        }
                        do {
                            try restoreLockedStep("remove newly created target \(recordLabel)") {
                                try SecurePatchFileSystem.removeFile(
                                    relativePath: record.relativePath,
                                    root: rootURL,
                                    expectedDigest: record.recoveryDigest ?? record.replacementDigest,
                                    expectedMode: record.recoveryMode ?? record.replacementMode,
                                    expectedIdentity: currentTarget?.identity
                                )
                            }
                        } catch let patchError as WQPatchError {
                            if case .targetModified = patchError { throw WQPatchError.stalePreview }
                            throw patchError
                        }
                    }
                }
            }
            recordPerformance("restore.replace", startedAt: replacementStartedAt)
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
                try writeJournal(&journal, to: journalFileURL)
            }
            do {
                try fileManager.removeItem(at: recoveryDirectory)
            } catch {
                restoreTraceError("RECOVERY DIRECTORY CLEANUP SECONDARY ERROR", error: error)
            }
        } catch {
            let operationError = error
            let lastPersistedRecoveryStatus = journal.status
            let lastPersistedRecoveryDirectory = journal.recoveryDirectoryName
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
                        try writeJournal(&journal, to: journalFileURL)
                    }
                } else {
                    journal.status = Status.applied
                    journal.recoveryDirectoryName = nil
                    for index in journal.records.indices {
                        journal.records[index].recoveryFile = nil
                        journal.records[index].recoveryMode = nil
                        journal.records[index].recoveryDigest = nil
                        journal.records[index].recoveryExisted = nil
                    }
                    try restoreLockedStep("persist journal after Restore rollback") {
                        try writeJournal(&journal, to: journalFileURL)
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
                restoreTrace(
                    "RESTORE ROLLBACK FAILED: last persisted recovery state " +
                        "status=\(lastPersistedRecoveryStatus) " +
                        "recoveryDirectory=\(lastPersistedRecoveryDirectory ?? "nil")"
                )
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
    ) throws -> RestoreAttemptPersistenceResult {
        guard var journal = try activeJournal(
            projectID: projectID,
            sourceRuleID: sourceRuleID,
            backupRoot: backupRoot,
            fileManager: fileManager,
            restoreDiagnostics: restoreDiagnostics
        ) else { return .noActiveJournal }
        guard journal.schemaVersion == schemaVersion, journal.integrityTag != nil else {
            return .skippedLegacyJournal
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
        return .persisted
    }

    static func backupInventory(
        projectID: UUID,
        projectName: String,
        packagePath: String,
        backupRoots: [URL],
        fileManager: FileManager = .default
    ) throws -> [[String: Any]] {
        var inventory: [[String: Any]] = []
        for root in backupRoots {
            let perRoot = try SecurePatchFileSystem.withReadTransactionLock(at: root) {
                try backupInventoryUnlocked(
                    projectID: projectID,
                    projectName: projectName,
                    packagePath: packagePath,
                    backupRoots: [root],
                    fileManager: fileManager
                )
            }
            inventory.append(contentsOf: perRoot)
        }
        return inventory
    }

    private static func backupInventoryUnlocked(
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
                            let recoveryExisted = record.recoveryExisted ?? (record.recoveryFile != nil)
                            if !recoveryExisted {
                                guard record.recoveryFile == nil,
                                      record.recoveryMode == nil,
                                      record.recoveryDigest == nil else {
                                    throw WQPatchError.recoveryRequired
                                }
                                continue
                            }
                            guard let recoveryName = record.recoveryFile,
                                  let recoveryMode = record.recoveryMode else {
                                throw WQPatchError.recoveryRequired
                            }
                            let recovery = try readSupportFile(name: recoveryName, directory: recoveryDirectory)
                            let expectedDigest = record.recoveryDigest ?? record.replacementDigest
                            guard WQPatchCodec.digest(recovery) == expectedDigest,
                                  record.recoveryDigest != nil || recoveryMode == record.replacementMode else {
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

    static func adoptLegacy3105Transaction(
        project: WQPatchProject,
        containerRoots: [String: URL],
        legacyBackupRoot: URL,
        backupRoot: URL,
        otherBackupRoots: [URL] = [],
        expectedLegacyPreviewToken: String? = nil,
        fileManager: FileManager = .default
    ) throws -> Bool {
        try WQPatchCodec.validate(project)
        let roots = try canonicalRoots(containerRoots, for: project.allBundleIdentifiers)
        let legacyRoot = legacyBackupRoot.standardizedFileURL
        var rootInfo = stat()
        guard legacyRoot.path.withCString({ lstat($0, &rootInfo) }) == 0 else {
            if errno == ENOENT { return false }
            throw WQPatchError.legacyMigrationUnsafe
        }
        guard rootInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
            throw WQPatchError.legacyMigrationUnsafe
        }
        try SecurePatchFileSystem.validateDirectory(legacyRoot)

        let legacyProjectDirectory = legacyRoot.appendingPathComponent(project.id.uuidString, isDirectory: true)
        var projectInfo = stat()
        guard legacyProjectDirectory.path.withCString({ lstat($0, &projectInfo) }) == 0 else {
            if errno == ENOENT { return false }
            throw WQPatchError.legacyMigrationUnsafe
        }
        guard projectInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
            throw WQPatchError.legacyMigrationUnsafe
        }
        try SecurePatchFileSystem.validateDirectory(legacyProjectDirectory)

        // Legacy journals are unauthenticated, so everything read here is
        // only a filter: the decisive revalidation runs again under the
        // transaction lock below, before anything is signed or copied, and
        // the adopted journal keeps legacySource provenance.
        func scanLegacyJournals() throws -> [(directory: URL, journal: Legacy3105Journal)] {
            let transactionDirectories = try fileManager.contentsOfDirectory(
                at: legacyProjectDirectory,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: [.skipsHiddenFiles]
            )
            var journals: [(directory: URL, journal: Legacy3105Journal)] = []
            for directory in transactionDirectories {
                guard UUID(uuidString: directory.lastPathComponent) != nil else { continue }
                let values = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                guard values.isDirectory == true, values.isSymbolicLink != true else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                try SecurePatchFileSystem.validateDirectory(directory)
                guard let journalData = try SecurePatchFileSystem.readFile(
                    relativePath: "journal.plist",
                    root: directory,
                    allowMissing: true
                )?.data else {
                    continue
                }
                let journal: Legacy3105Journal
                do {
                    journal = try PropertyListDecoder().decode(Legacy3105Journal.self, from: journalData)
                } catch {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                guard journal.schemaVersion == 2,
                      journal.transactionID == UUID(uuidString: directory.lastPathComponent),
                      journal.projectID == project.id else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                journals.append((directory, journal))
            }
            return journals
        }

        // An older applied/prepared transaction must never be resurrected
        // when a later transaction (restored, rolled back, or any other)
        // superseded it; equal timestamps with a terminal state are
        // ambiguous and also rejected.
        func validateNotSuperseded(
            _ candidate: (directory: URL, journal: Legacy3105Journal),
            among journals: [(directory: URL, journal: Legacy3105Journal)]
        ) throws {
            for other in journals where other.journal.transactionID != candidate.journal.transactionID {
                if other.journal.createdAt > candidate.journal.createdAt {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                if other.journal.createdAt == candidate.journal.createdAt,
                   other.journal.status == .restored || other.journal.status == .rolledBack {
                    throw WQPatchError.legacyMigrationUnsafe
                }
            }
        }

        let scannedJournals = try scanLegacyJournals()
        var candidate: (directory: URL, journal: Legacy3105Journal)?
        for entry in scannedJournals {
            guard entry.journal.status == .applied || entry.journal.status == .prepared else { continue }
            guard case nil = candidate else { throw WQPatchError.legacyMigrationUnsafe }
            candidate = entry
        }
        guard let candidate else { return false }
        try validateNotSuperseded(candidate, among: scannedJournals)
        guard !project.rules.isEmpty else {
            throw WQPatchError.legacyMigrationUnsafe
        }

        let destinationTransaction = backupRoot
            .appendingPathComponent(project.id.uuidString, isDirectory: true)
            .appendingPathComponent(candidate.journal.transactionID.uuidString, isDirectory: true)
        if fileManager.fileExists(atPath: destinationTransaction.path) { return false }

        let rulesByID = Dictionary(uniqueKeysWithValues: project.rules.map { ($0.id, $0) })
        guard rulesByID.count == project.rules.count,
              candidate.journal.records.count == project.rules.count else {
            throw WQPatchError.legacyMigrationUnsafe
        }
        let requiredDirectories = try requiredDirectories(for: project)
        let requiredDirectoryKeys = Set(requiredDirectories.map { "\($0.bundleID)\0\($0.relativePath)" })
        var seenDirectoryKeys = Set<String>()
        let legacyFingerprint: (String, URL) throws -> Data = { bundleID, root in
            let canonicalRoot = try SecurePatchFileSystem.canonicalRoot(
                root,
                forBundleIdentifier: bundleID
            )
            return WQPatchCodec.digest(Data(canonicalRoot.path.utf8))
        }
        for directory in candidate.journal.createdDirectories ?? [] {
            guard try WQPatchCodec.canonicalBundle(directory.bundleID) == directory.bundleID,
                  try WQPatchCodec.canonicalRelative(directory.relativePath) == directory.relativePath,
                  let root = roots[directory.bundleID],
                  try legacyFingerprint(directory.bundleID, root) == directory.containerFingerprint else {
                throw WQPatchError.legacyMigrationUnsafe
            }
            let key = "\(directory.bundleID)\0\(directory.relativePath)"
            guard requiredDirectoryKeys.contains(key), seenDirectoryKeys.insert(key).inserted else {
                throw WQPatchError.legacyMigrationUnsafe
            }
        }

        var preparedRecords: [(rule: WQPatchRule, originalData: Data?, originalMode: UInt16?)] = []
        var seenRuleIDs = Set<UUID>()
        for legacyRecord in candidate.journal.records {
            guard seenRuleIDs.insert(legacyRecord.ruleID).inserted,
                  let rule = rulesByID[legacyRecord.ruleID],
                  rule.bundleID == legacyRecord.bundleID,
                  try WQPatchCodec.canonicalBundle(legacyRecord.bundleID) == legacyRecord.bundleID,
                  try WQPatchCodec.canonicalRelative(legacyRecord.relativePath) == legacyRecord.relativePath,
                  rule.relativePath == legacyRecord.relativePath,
                  WQPatchCodec.digest(rule.replacementData) == legacyRecord.replacementDigest,
                  let root = roots[legacyRecord.bundleID],
                  try legacyFingerprint(legacyRecord.bundleID, root) == legacyRecord.containerFingerprint else {
                throw WQPatchError.legacyMigrationUnsafe
            }

            var originalData: Data?
            var originalMode: UInt16?
            if legacyRecord.originalExisted {
                guard let backupName = legacyRecord.backupFilename,
                      backupName == "\(legacyRecord.ruleID.uuidString).original",
                      !backupName.isEmpty,
                      backupName != ".",
                      backupName != "..",
                      !backupName.contains("/"),
                      !backupName.contains("\\"),
                      let snapshot = try SecurePatchFileSystem.readFile(
                        relativePath: backupName,
                        root: candidate.directory,
                        allowMissing: false
                      ),
                      let expectedDigest = legacyRecord.originalDigest,
                      WQPatchCodec.digest(snapshot.data) == expectedDigest else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                originalData = snapshot.data
                originalMode = snapshot.mode
            } else if legacyRecord.backupFilename != nil || legacyRecord.originalDigest != nil {
                throw WQPatchError.legacyMigrationUnsafe
            }

            if let appliedName = legacyRecord.appliedFilename {
                guard !appliedName.isEmpty,
                      appliedName == "\(legacyRecord.ruleID.uuidString).applied",
                      appliedName != ".",
                      appliedName != "..",
                      !appliedName.contains("/"),
                      !appliedName.contains("\\"),
                      let applied = try SecurePatchFileSystem.readFile(
                        relativePath: appliedName,
                        root: candidate.directory,
                        allowMissing: false
                      ),
                      WQPatchCodec.digest(applied.data) == legacyRecord.replacementDigest else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
            }
            preparedRecords.append((rule, originalData, originalMode))
        }
        guard seenRuleIDs == Set(project.rules.map(\.id)) else {
            throw WQPatchError.legacyMigrationUnsafe
        }

        var directoryPlan: [DirectoryPlanEntry] = []
        for target in requiredDirectories {
            guard let root = roots[target.bundleID],
                  let identity = try SecurePatchFileSystem.directoryIdentity(
                    relativePath: target.relativePath,
                    root: root
                  ) else {
                throw WQPatchError.legacyMigrationUnsafe
            }
            directoryPlan.append(DirectoryPlanEntry(
                bundleID: target.bundleID,
                relativePath: target.relativePath,
                preexistingIdentity: identity
            ))
        }

        try fileManager.createDirectory(at: backupRoot, withIntermediateDirectories: true)
        try SecurePatchFileSystem.validateDirectory(backupRoot)
        return try SecurePatchFileSystem.withTransactionLock(at: backupRoot) {
            if fileManager.fileExists(atPath: destinationTransaction.path) { return false }
            // Decisive revalidation under the lock: the legacy journal,
            // backups, superseding transactions, directory identities, and
            // the real current state of every destination are all re-read
            // here, so a change between the pre-lock filter and adoption
            // (including applied -> restored) rejects instead of signing
            // stale unauthenticated data. Nothing has been created yet, so
            // rejection leaves no partial journal or staging behind.
            let rescannedJournals = try scanLegacyJournals()
            guard let currentCandidate = rescannedJournals.first(where: {
                $0.journal.transactionID == candidate.journal.transactionID
            }), currentCandidate.directory == candidate.directory,
               currentCandidate.journal == candidate.journal else {
                throw WQPatchError.legacyMigrationUnsafe
            }
            try validateNotSuperseded(candidate, among: rescannedJournals)
            for (legacyRecord, prepared) in zip(candidate.journal.records, preparedRecords) {
                guard prepared.rule.id == legacyRecord.ruleID,
                      let root = roots[legacyRecord.bundleID] else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                if legacyRecord.originalExisted {
                    guard let backupName = legacyRecord.backupFilename,
                          let expectedDigest = legacyRecord.originalDigest,
                          let snapshot = try SecurePatchFileSystem.readFile(
                            relativePath: backupName,
                            root: candidate.directory,
                            allowMissing: false
                          ),
                          WQPatchCodec.digest(snapshot.data) == expectedDigest,
                          snapshot.data == prepared.originalData else {
                        throw WQPatchError.legacyMigrationUnsafe
                    }
                }
                if let appliedName = legacyRecord.appliedFilename {
                    guard let applied = try SecurePatchFileSystem.readFile(
                        relativePath: appliedName,
                        root: candidate.directory,
                        allowMissing: false
                    ), WQPatchCodec.digest(applied.data) == legacyRecord.replacementDigest else {
                        throw WQPatchError.legacyMigrationUnsafe
                    }
                }
                // Real destination state must match the journaled status:
                // replacement (applied, or prepared interrupted after some
                // writes), the recorded original, or absence only for a
                // patch-created file. Anything else is ambiguous or foreign
                // and rejects adoption. Legacy journals carry no modes, so
                // this is a digest-level check; Restore revalidates fully.
                let current = try SecurePatchFileSystem.readFile(
                    relativePath: legacyRecord.relativePath,
                    root: root,
                    allowMissing: true
                )
                let currentDigest = current.map { WQPatchCodec.digest($0.data) }
                let isReplacement = currentDigest == legacyRecord.replacementDigest
                let isOriginal = legacyRecord.originalExisted
                    && currentDigest != nil
                    && currentDigest == legacyRecord.originalDigest
                let isAbsentCreatedFile = !legacyRecord.originalExisted && current == nil
                guard candidate.journal.status == .applied || candidate.journal.status == .prepared,
                      isReplacement || isOriginal || isAbsentCreatedFile else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
            }
            directoryPlan = try requiredDirectories.map { target in
                guard let root = roots[target.bundleID],
                      let identity = try SecurePatchFileSystem.directoryIdentity(
                        relativePath: target.relativePath,
                        root: root
                      ) else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                return DirectoryPlanEntry(
                    bundleID: target.bundleID,
                    relativePath: target.relativePath,
                    preexistingIdentity: identity
                )
            }
            if let expectedLegacyPreviewToken {
                let consent: LegacyRestorePreviewReceipt = try decodePreviewToken(
                    expectedLegacyPreviewToken,
                    kind: "legacy-adoption",
                    backupRoot: backupRoot
                )
                guard let currentLegacyState = try readLegacy3105RestoreState(
                    project: project,
                    roots: roots,
                    legacyBackupRoots: [legacyRoot],
                    allowChangedTargets: consent.allowChangedTargets,
                    fileManager: fileManager
                ), currentLegacyState.canAdopt,
                   currentLegacyState.receipt == consent else {
                    throw WQPatchError.stalePreview
                }
            }
            for otherRoot in [backupRoot] + otherBackupRoots {
                let history: [[String: Any]]
                if otherRoot.standardizedFileURL == backupRoot.standardizedFileURL {
                    history = try backupInventoryUnlocked(
                        projectID: project.id,
                        projectName: project.name,
                        packagePath: "",
                        backupRoots: [otherRoot],
                        fileManager: fileManager
                    )
                } else {
                    history = try SecurePatchFileSystem.withReadTransactionLock(at: otherRoot) {
                        try backupInventoryUnlocked(
                            projectID: project.id,
                            projectName: project.name,
                            packagePath: "",
                            backupRoots: [otherRoot],
                            fileManager: fileManager
                        )
                    }
                }
                guard !modernHistorySupersedesLegacy(
                    history,
                    transactionID: candidate.journal.transactionID,
                    createdAt: candidate.journal.createdAt
                ) else {
                    throw WQPatchError.stalePreview
                }
            }
            let destinationProjectDirectory = destinationTransaction.deletingLastPathComponent()
            try fileManager.createDirectory(
                at: destinationProjectDirectory,
                withIntermediateDirectories: true
            )
            try SecurePatchFileSystem.validateDirectory(destinationProjectDirectory)
            if try recoverLegacyMigrationStaging(
                project: project,
                candidate: candidate.journal,
                preparedRecords: preparedRecords,
                roots: roots,
                projectDirectory: destinationProjectDirectory,
                destinationTransaction: destinationTransaction,
                fileManager: fileManager
            ) {
                return true
            }
            let staging = destinationProjectDirectory.appendingPathComponent(
                "\(legacyMigrationStagingPrefix)\(UUID().uuidString)",
                isDirectory: true
            )
            try fileManager.createDirectory(at: staging, withIntermediateDirectories: false)
            var records: [Record] = []
                for (index, prepared) in preparedRecords.enumerated() {
                    guard let containerRoot = roots[prepared.rule.bundleID] else {
                        throw WQPatchError.legacyMigrationUnsafe
                    }
                    var originalName: String?
                    if let originalData = prepared.originalData {
                        let name = "original-\(index).bin"
                        try writeSupportFile(originalData, name: name, directory: staging, mode: 0o600)
                        guard try readSupportFile(name: name, directory: staging) == originalData else {
                            throw WQPatchError.legacyMigrationUnsafe
                        }
                        originalName = name
                    }
                    let current = try SecurePatchFileSystem.readFile(
                        relativePath: prepared.rule.relativePath,
                        root: containerRoot,
                        allowMissing: true
                    )
                    records.append(Record(
                        ruleID: prepared.rule.id,
                        bundleID: prepared.rule.bundleID,
                        relativePath: prepared.rule.relativePath,
                        originalExisted: prepared.originalData != nil,
                        originalBackup: originalName,
                        originalDigest: prepared.originalData.map(WQPatchCodec.digest),
                        originalMode: prepared.originalMode,
                        replacementMode: current?.mode ?? prepared.originalMode ?? 0o600,
                        replacementDigest: WQPatchCodec.digest(prepared.rule.replacementData),
                        recoveryFile: nil,
                        recoveryMode: nil,
                        recoveryDigest: nil,
                        recoveryExisted: nil
                    ))
                }

                let bundleIDs = project.allBundleIdentifiers
                guard let primaryBundleID = bundleIDs.first,
                      let primaryRoot = roots[primaryBundleID] else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                var containerFingerprints: [String: Data] = [:]
                for (bundleID, root) in roots {
                    containerFingerprints[bundleID] = try SecurePatchFileSystem.fingerprint(root)
                }
                var journal = Journal(
                    schemaVersion: schemaVersion,
                    transactionID: candidate.journal.transactionID,
                    projectID: project.id,
                    sourceRuleID: nil,
                    bundleID: primaryBundleID,
                    containerFingerprint: try SecurePatchFileSystem.fingerprint(primaryRoot),
                    createdAt: candidate.journal.createdAt,
                    status: candidate.journal.status == .applied ? .applied : .prepared,
                    records: records,
                    createdDirectories: [],
                    recoveryDirectoryName: nil,
                    restoreAttempts: nil,
                    bundleIdentifiers: bundleIDs,
                    containerFingerprints: containerFingerprints,
                    createdDirectoryTargets: [],
                    declaredDirectoryTargets: project.directories.map {
                        TargetPath(bundleID: $0.bundleID, relativePath: $0.relativePath)
                    }.sorted(by: targetPathSort),
                    directoryPlan: directoryPlan,
                    createdDirectoryIdentities: [],
                    integrityTag: nil,
                    legacySource: true,
                    pendingDirectoryTarget: nil
                )
                try ensureJournalIntegrityKeyExists()
                try writeJournal(&journal, to: staging.appendingPathComponent(journalName))
#if WQPATCH_TESTING
                testAfterLegacyMigrationJournalWrite?()
#endif
                try SecurePatchFileSystem.renameDirectoryExclusively(
                    from: staging,
                    to: destinationTransaction
                )
                return true
        }
    }

    private static func recoverLegacyMigrationStaging(
            project: WQPatchProject,
            candidate: Legacy3105Journal,
            preparedRecords: [(rule: WQPatchRule, originalData: Data?, originalMode: UInt16?)],
            roots: [String: URL],
            projectDirectory: URL,
            destinationTransaction: URL,
            fileManager: FileManager
        ) throws -> Bool {
            let entries = try fileManager.contentsOfDirectory(
                at: projectDirectory,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: []
            )
            for staging in entries {
                let name = staging.lastPathComponent
                guard name.hasPrefix(legacyMigrationStagingPrefix),
                      UUID(uuidString: String(name.dropFirst(legacyMigrationStagingPrefix.count))) != nil else {
                    continue
                }
                let values = try staging.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                guard values.isDirectory == true, values.isSymbolicLink != true else {
                    throw WQPatchError.recoveryRequired
                }
                try SecurePatchFileSystem.validateDirectory(staging)

                let journalURL = staging.appendingPathComponent(journalName)
                guard fileManager.fileExists(atPath: journalURL.path) else {
                    throw WQPatchError.recoveryRequired
                }
                let journalValues = try journalURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
                guard journalValues.isRegularFile == true, journalValues.isSymbolicLink != true else {
                    throw WQPatchError.recoveryRequired
                }

                let journal: Journal
                do {
                    journal = try readJournal(journalURL)
                } catch let error as WQPatchError {
                    switch error {
                    case .journalCorrupt, .journalTooLarge, .journalStructureInvalid, .recoveryRequired:
                        throw WQPatchError.recoveryRequired
                    default:
                        throw error
                    }
                }
                let expectedStatus: Status = candidate.status == .applied ? .applied : .prepared
                guard journal.schemaVersion == schemaVersion,
                      journal.projectID == project.id,
                      journal.transactionID == candidate.transactionID,
                      journal.createdAt == candidate.createdAt,
                      journal.status == expectedStatus,
                      journal.legacySource == true,
                      journal.sourceRuleID == nil,
                      journal.recoveryDirectoryName == nil,
                      journal.records.count == preparedRecords.count,
                      Set(journal.records.map(\.ruleID)).count == journal.records.count,
                      try journalBundleIdentifiers(journal) == project.allBundleIdentifiers else {
                    throw WQPatchError.recoveryRequired
                }
                let recordsByID = Dictionary(uniqueKeysWithValues: journal.records.map { ($0.ruleID, $0) })
                guard recordsByID.count == journal.records.count else {
                    throw WQPatchError.recoveryRequired
                }
                var expectedContents: Set<String> = [journalName]
                var recordsMatch = true
                for (index, prepared) in preparedRecords.enumerated() {
                    guard let record = recordsByID[prepared.rule.id],
                          (record.bundleID ?? journal.bundleID) == prepared.rule.bundleID,
                          record.relativePath == prepared.rule.relativePath,
                          record.originalExisted == (prepared.originalData != nil),
                          record.originalDigest == prepared.originalData.map(WQPatchCodec.digest),
                          record.originalMode == prepared.originalMode,
                          record.replacementDigest == WQPatchCodec.digest(prepared.rule.replacementData),
                          record.recoveryFile == nil,
                          record.recoveryDigest == nil,
                          record.recoveryExisted == nil else {
                        recordsMatch = false
                        break
                    }
                    if let backupName = record.originalBackup {
                        guard backupName == "original-\(index).bin",
                              prepared.originalData != nil else {
                            recordsMatch = false
                            break
                        }
                        expectedContents.insert(backupName)
                    } else if prepared.originalData != nil {
                        recordsMatch = false
                        break
                    }
                }
                guard recordsMatch else { throw WQPatchError.recoveryRequired }

                let stagingContents = try fileManager.contentsOfDirectory(
                    at: staging,
                    includingPropertiesForKeys: nil,
                    options: []
                )
                guard Set(stagingContents.map(\.lastPathComponent)) == expectedContents else {
                    throw WQPatchError.recoveryRequired
                }
                let bundleIDs = try journalBundleIdentifiers(journal)
                try validateJournalContents(journal, bundleIDs: bundleIDs)
                let journalRoots = try rootsForJournal(
                    journal,
                    suppliedRoots: roots,
                    restoreDiagnostics: true
                )
                let evaluation = try currentRestorePreviewReceipt(
                    projectID: project.id,
                    journal: journal,
                    journalFileURL: journalURL,
                    transactionDirectory: staging,
                    roots: journalRoots,
                    allowChangedTargets: false
                )
                let receipt = evaluation.receipt
                guard receipt.targets.allSatisfy({
                    $0.classification == "patched" || $0.classification == "already_restored"
                }), !fileManager.fileExists(atPath: destinationTransaction.path) else {
                    throw WQPatchError.recoveryRequired
                }
                try SecurePatchFileSystem.renameDirectoryExclusively(
                    from: staging,
                    to: destinationTransaction
                )
                return true
            }
            return false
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
                candidate = try SecurePatchFileSystem.withReadTransactionLock(at: backupRoot) {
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

    private static func restoreTargetSnapshot(
        _ current: SecurePatchFileSystem.FileSnapshot?,
        record: Record,
        journal: Journal,
        precomputedDigest: Data? = nil,
        classification: String? = nil
    ) -> RestorePreviewTargetSnapshot {
        let targetClassification: String
        let currentDigest = precomputedDigest ?? current.map { WQPatchCodec.digest($0.data) }
        if let classification {
            targetClassification = classification
        } else if let current, let digest = currentDigest {
            let isReplacement = digest == record.replacementDigest
                && current.mode == record.replacementMode
            let isOriginal = record.originalExisted
                && record.originalDigest == digest
                && record.originalMode == current.mode
            if isReplacement {
                targetClassification = "patched"
            } else if isOriginal {
                targetClassification = "already_restored"
            } else if journal.status == .prepared || journal.status == .applying {
                targetClassification = "conflict"
            } else if !record.originalExisted {
                targetClassification = "conflict"
            } else {
                targetClassification = "modified"
            }
        } else if record.originalExisted {
            targetClassification = "missing"
        } else {
            targetClassification = "already_restored"
        }
        return RestorePreviewTargetSnapshot(
            bundleID: record.bundleID ?? journal.bundleID,
            relativePath: record.relativePath,
            classification: targetClassification,
            existed: current != nil,
            digest: currentDigest,
            mode: current?.mode,
            identity: current?.identity
        )
    }

    private static func currentRestorePreviewReceipt(
        projectID: UUID,
        journal: Journal,
        journalFileURL: URL,
        transactionDirectory: URL,
        roots: [String: URL],
        allowChangedTargets: Bool,
        cacheBackupPayloads: Bool = false
    ) throws -> RestorePreviewEvaluation {
        guard journal.projectID == projectID else { throw WQPatchError.stalePreview }
        if journal.status == .applied || journal.status == .restoring {
            if journal.schemaVersion == schemaVersion {
                try verifyDirectoryPlan(journal, roots: roots, allowRemovedOwned: true)
            } else {
                let legacyCreatedDirectoryTargets = try directoryTargets(in: journal)
                guard legacyCreatedDirectoryTargets.isEmpty else {
                    throw WQPatchError.recoveryRequired
                }
            }
        }
        let journalSnapshot = try SecurePatchFileSystem.readSupportFile(
            name: journalFileURL.lastPathComponent,
            directory: transactionDirectory
        )
        var backupPayloads: [String: VerifiedRestoreBackup] = [:]
        var cachedBackupBytes = 0
        let backups = try journal.records.compactMap { record -> RestorePreviewBackupSnapshot? in
            guard record.originalExisted else { return nil }
            guard let name = record.originalBackup, let expectedDigest = record.originalDigest else {
                throw WQPatchError.restoreFailed
            }
            let backup = try SecurePatchFileSystem.readSupportFile(
                name: name,
                directory: transactionDirectory
            )
            let digest = WQPatchCodec.digest(backup.data)
            guard digest == expectedDigest else { throw WQPatchError.restoreFailed }
            if cacheBackupPayloads,
               backup.data.count <= Self.restoreBackupCacheLimit - cachedBackupBytes {
                backupPayloads[name] = VerifiedRestoreBackup(snapshot: backup, digest: digest)
                cachedBackupBytes += backup.data.count
            }
            return RestorePreviewBackupSnapshot(
                name: name,
                size: Int64(backup.data.count),
                digest: digest,
                identity: backup.identity
            )
        }.sorted { $0.name < $1.name }
        let targets = try journal.records.map { record -> RestorePreviewTargetSnapshot in
            guard let root = roots[record.bundleID ?? journal.bundleID] else {
                throw WQPatchError.recoveryRequired
            }
            let current = try SecurePatchFileSystem.readFile(
                relativePath: record.relativePath,
                root: root,
                allowMissing: true
            )
            return restoreTargetSnapshot(current, record: record, journal: journal)
        }.sorted { $0.key < $1.key }
        return RestorePreviewEvaluation(
            receipt: RestorePreviewReceipt(
                projectID: projectID,
                transactionID: journal.transactionID,
                transactionDirectoryIdentity: try SecurePatchFileSystem.directoryIdentity(at: transactionDirectory),
                journalDigest: WQPatchCodec.digest(journalSnapshot.data),
                journalIdentity: journalSnapshot.identity,
                backups: backups,
                targets: targets,
                roots: try rootSnapshots(roots),
                allowChangedTargets: allowChangedTargets
            ),
            backupPayloads: backupPayloads
        )
    }

    private static func makeRestorePreviewToken(_ receipt: RestorePreviewReceipt) throws -> String {
        try makePreviewToken(kind: "restore", receipt: receipt)
    }

    private static func decodeRestorePreviewToken(
        _ token: String,
        projectID: UUID,
        transactionID: UUID,
        allowChangedTargets: Bool,
        expectedBundleIDs: [String],
        backupRoot: URL
    ) throws -> RestorePreviewReceipt {
        // Single use via consumed nonce; forgery or any alteration of the
        // envelope (including flipping allowChangedTargets inside the
        // receipt) fails the HMAC tag. All of these yield stalePreview.
        let receipt: RestorePreviewReceipt = try decodePreviewToken(
            token,
            kind: "restore",
            backupRoot: backupRoot
        )
        guard receipt.projectID == projectID,
              receipt.transactionID == transactionID,
              receipt.allowChangedTargets == allowChangedTargets,
              Set(receipt.targets.map(\.key)).count == receipt.targets.count,
              Set(receipt.backups.map(\.name)).count == receipt.backups.count else {
            throw WQPatchError.stalePreview
        }
        try validateRootSnapshots(receipt.roots, expectedBundleIDs: expectedBundleIDs)
        return receipt
    }

    private static func restorePreviewReceiptFromToken(
        _ token: String,
        projectID: UUID,
        transactionID: UUID?,
        allowChangedTargets: Bool,
        backupRoot: URL
    ) throws -> RestorePreviewReceipt {
        // This preflight only reads the authenticated receipt. The nonce is
        // consumed later by decodeRestorePreviewToken during Restore.
        let receipt: RestorePreviewReceipt = try decodePreviewToken(
            token,
            kind: "restore",
            backupRoot: backupRoot,
            consumeNonce: false
        )
        let bundleIDs = receipt.roots.map(\.bundleID)
        guard receipt.projectID == projectID,
              transactionID == nil || receipt.transactionID == transactionID,
              receipt.allowChangedTargets == allowChangedTargets,
              !bundleIDs.isEmpty,
              Set(bundleIDs).count == bundleIDs.count,
              Set(receipt.targets.map(\.key)).count == receipt.targets.count,
              Set(receipt.backups.map(\.name)).count == receipt.backups.count else {
            throw WQPatchError.stalePreview
        }
        try validateRootSnapshots(receipt.roots, expectedBundleIDs: bundleIDs)
        return receipt
    }

    private static func restorePreviewJournalMatches(
        _ receipt: RestorePreviewReceipt,
        backupRoot: URL
    ) throws -> Bool {
        let transactionDirectory = backupRoot
            .appendingPathComponent(receipt.projectID.uuidString, isDirectory: true)
            .appendingPathComponent(receipt.transactionID.uuidString, isDirectory: true)
        let snapshot: SecurePatchFileSystem.FileSnapshot
        do {
            snapshot = try SecurePatchFileSystem.readSupportFile(
                name: journalName,
                directory: transactionDirectory,
                maximumBytes: maximumJournalBytes,
                expectedDirectoryIdentity: receipt.transactionDirectoryIdentity
            )
        } catch let error as WQPatchError {
            switch error {
            case .journalTooLarge, .recoveryRequired:
                return false
            default:
                throw error
            }
        }
        return snapshot.identity == receipt.journalIdentity
            && WQPatchCodec.digest(snapshot.data) == receipt.journalDigest
    }

    private static func validateRestorePreviewFiles(
        _ receipt: RestorePreviewReceipt,
        backupRoot: URL
    ) throws {
        restoreTrace(
            "PREVIEW RECEIPT JOURNAL CHECK: transaction=\(receipt.transactionID) before restoreLocked"
        )
        guard try restorePreviewJournalMatches(receipt, backupRoot: backupRoot) else {
            restoreTrace("PREVIEW RECEIPT STALE: journal identity or digest changed")
            throw WQPatchError.stalePreview
        }

        let transactionDirectory = backupRoot
            .appendingPathComponent(receipt.projectID.uuidString, isDirectory: true)
            .appendingPathComponent(receipt.transactionID.uuidString, isDirectory: true)
        for expected in receipt.backups {
            guard let expectedSize = expected.size else {
                restoreTrace(
                    "PREVIEW RECEIPT STALE: authenticated backup size is absent " +
                        "name=\(expected.name) before restoreLocked"
                )
                throw WQPatchError.stalePreview
            }
            let snapshot: SecurePatchFileSystem.FileSnapshot
            do {
                snapshot = try SecurePatchFileSystem.readSupportFile(
                    name: expected.name,
                    directory: transactionDirectory,
                    expectedDirectoryIdentity: receipt.transactionDirectoryIdentity
                )
            } catch let error as WQPatchError {
                guard case .recoveryRequired = error else { throw error }
                restoreTrace(
                    "PREVIEW RECEIPT STALE: backup missing or replaced " +
                        "name=\(expected.name) before restoreLocked"
                )
                throw WQPatchError.stalePreview
            }

            let actualSize = snapshot.stamp?.size ?? Int64(snapshot.data.count)
            let actualDigest = WQPatchCodec.digest(snapshot.data)
            restoreTrace(
                "PREVIEW RECEIPT BACKUP CHECK: name=\(expected.name) " +
                    "identityMatches=\(snapshot.identity == expected.identity) " +
                    "size=\(actualSize) expectedSize=\(expectedSize) " +
                    "digestMatches=\(actualDigest == expected.digest)"
            )
            guard snapshot.identity == expected.identity,
                  actualSize == expectedSize,
                  actualDigest == expected.digest else {
                restoreTrace(
                    "PREVIEW RECEIPT STALE: backup changed after preview " +
                        "name=\(expected.name) before restoreLocked"
                )
                throw WQPatchError.stalePreview
            }
        }
        restoreTrace(
            "PREVIEW RECEIPT VALIDATION PASS: journal and backups match before restoreLocked"
        )
    }

    private static func readLegacy3105RestoreState(
        project: WQPatchProject,
        roots: [String: URL],
        legacyBackupRoots: [URL],
        allowChangedTargets: Bool,
        fileManager: FileManager
    ) throws -> LegacyRestoreReadState? {
        let requiredDirectories = try requiredDirectories(for: project)
        let requiredDirectoryKeys = Set(requiredDirectories.map {
            "\($0.bundleID)\0\($0.relativePath)"
        })
        let legacyFingerprint: (String, URL) throws -> Data = { bundleID, root in
            let canonicalRoot = try SecurePatchFileSystem.canonicalRoot(
                root,
                forBundleIdentifier: bundleID
            )
            return WQPatchCodec.digest(Data(canonicalRoot.path.utf8))
        }
        var result: LegacyRestoreReadState?

        for suppliedLegacyRoot in legacyBackupRoots {
            let legacyRoot = suppliedLegacyRoot.standardizedFileURL
            var rootInfo = stat()
            guard legacyRoot.path.withCString({ lstat($0, &rootInfo) }) == 0 else {
                if errno == ENOENT { continue }
                throw WQPatchError.legacyMigrationUnsafe
            }
            guard rootInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
                throw WQPatchError.legacyMigrationUnsafe
            }
            try SecurePatchFileSystem.validateDirectory(legacyRoot)

            let projectDirectory = legacyRoot.appendingPathComponent(
                project.id.uuidString,
                isDirectory: true
            )
            var projectInfo = stat()
            guard projectDirectory.path.withCString({ lstat($0, &projectInfo) }) == 0 else {
                if errno == ENOENT { continue }
                throw WQPatchError.legacyMigrationUnsafe
            }
            guard projectInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
                throw WQPatchError.legacyMigrationUnsafe
            }
            try SecurePatchFileSystem.validateDirectory(projectDirectory)

            var journals: [(
                directory: URL,
                journal: Legacy3105Journal,
                snapshot: SecurePatchFileSystem.FileSnapshot
            )] = []
            let transactionDirectories = try fileManager.contentsOfDirectory(
                at: projectDirectory,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: [.skipsHiddenFiles]
            )
            for directory in transactionDirectories {
                guard UUID(uuidString: directory.lastPathComponent) != nil else { continue }
                let values = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                guard values.isDirectory == true, values.isSymbolicLink != true else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                try SecurePatchFileSystem.validateDirectory(directory)
                guard let snapshot = try SecurePatchFileSystem.readFile(
                    relativePath: "journal.plist",
                    root: directory,
                    allowMissing: true
                ) else {
                    continue
                }
                let journal: Legacy3105Journal
                do {
                    journal = try PropertyListDecoder().decode(
                        Legacy3105Journal.self,
                        from: snapshot.data
                    )
                } catch {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                guard journal.schemaVersion == 2,
                      journal.transactionID == UUID(uuidString: directory.lastPathComponent),
                      journal.projectID == project.id else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                journals.append((directory, journal, snapshot))
            }

            var candidate: (
                directory: URL,
                journal: Legacy3105Journal,
                snapshot: SecurePatchFileSystem.FileSnapshot
            )?
            for entry in journals where entry.journal.status == .applied
                || entry.journal.status == .prepared {
                guard candidate == nil else { throw WQPatchError.legacyMigrationUnsafe }
                candidate = entry
            }
            guard let candidate else { continue }
            for other in journals where other.journal.transactionID != candidate.journal.transactionID {
                if other.journal.createdAt > candidate.journal.createdAt {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                if other.journal.createdAt == candidate.journal.createdAt,
                   other.journal.status == .restored || other.journal.status == .rolledBack {
                    throw WQPatchError.legacyMigrationUnsafe
                }
            }
            guard !project.rules.isEmpty else { throw WQPatchError.legacyMigrationUnsafe }

            let rulesByID = Dictionary(uniqueKeysWithValues: project.rules.map { ($0.id, $0) })
            guard rulesByID.count == project.rules.count,
                  candidate.journal.records.count == project.rules.count else {
                throw WQPatchError.legacyMigrationUnsafe
            }
            var declaredDirectoryKeys = Set<String>()
            for directory in candidate.journal.createdDirectories ?? [] {
                guard try WQPatchCodec.canonicalBundle(directory.bundleID) == directory.bundleID,
                      try WQPatchCodec.canonicalRelative(directory.relativePath) == directory.relativePath,
                      let root = roots[directory.bundleID],
                      try legacyFingerprint(directory.bundleID, root) == directory.containerFingerprint else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                let key = "\(directory.bundleID)\0\(directory.relativePath)"
                guard requiredDirectoryKeys.contains(key),
                      declaredDirectoryKeys.insert(key).inserted else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
            }

            var backups: [RestorePreviewBackupSnapshot] = []
            var targetSnapshots: [RestorePreviewTargetSnapshot] = []
            var canAdopt = candidate.journal.status == .applied
                || candidate.journal.status == .prepared
            var seenRuleIDs = Set<UUID>()
            for record in candidate.journal.records {
                guard seenRuleIDs.insert(record.ruleID).inserted,
                      let rule = rulesByID[record.ruleID],
                      rule.bundleID == record.bundleID,
                      try WQPatchCodec.canonicalBundle(record.bundleID) == record.bundleID,
                      try WQPatchCodec.canonicalRelative(record.relativePath) == record.relativePath,
                      rule.relativePath == record.relativePath,
                      WQPatchCodec.digest(rule.replacementData) == record.replacementDigest,
                      let root = roots[record.bundleID],
                      try legacyFingerprint(record.bundleID, root) == record.containerFingerprint else {
                    throw WQPatchError.legacyMigrationUnsafe
                }

                if record.originalExisted {
                    guard let backupName = record.backupFilename,
                          backupName == "\(record.ruleID.uuidString).original",
                          !backupName.contains("/"),
                          !backupName.contains("\\"),
                          let backup = try SecurePatchFileSystem.readFile(
                            relativePath: backupName,
                            root: candidate.directory,
                            allowMissing: false
                          ),
                          let expectedDigest = record.originalDigest,
                          WQPatchCodec.digest(backup.data) == expectedDigest else {
                        throw WQPatchError.legacyMigrationUnsafe
                    }
                    backups.append(RestorePreviewBackupSnapshot(
                        name: backupName,
                        size: Int64(backup.data.count),
                        digest: expectedDigest,
                        identity: backup.identity
                    ))
                } else if record.backupFilename != nil || record.originalDigest != nil {
                    throw WQPatchError.legacyMigrationUnsafe
                }

                if let appliedName = record.appliedFilename {
                    guard appliedName == "\(record.ruleID.uuidString).applied",
                          let applied = try SecurePatchFileSystem.readFile(
                            relativePath: appliedName,
                            root: candidate.directory,
                            allowMissing: false
                          ),
                          WQPatchCodec.digest(applied.data) == record.replacementDigest else {
                        throw WQPatchError.legacyMigrationUnsafe
                    }
                    backups.append(RestorePreviewBackupSnapshot(
                        name: appliedName,
                        size: Int64(applied.data.count),
                        digest: record.replacementDigest,
                        identity: applied.identity
                    ))
                }

                let current = try SecurePatchFileSystem.readFile(
                    relativePath: record.relativePath,
                    root: root,
                    allowMissing: true
                )
                let currentDigest = current.map { WQPatchCodec.digest($0.data) }
                let isReplacement = currentDigest == record.replacementDigest
                let isOriginal = record.originalExisted
                    && currentDigest != nil
                    && currentDigest == record.originalDigest
                let isAbsentCreatedFile = !record.originalExisted && current == nil
                let classification: String
                if isReplacement {
                    classification = "patched"
                } else if isOriginal || isAbsentCreatedFile {
                    classification = "already_restored"
                } else if current == nil {
                    classification = "missing"
                    canAdopt = false
                } else if record.originalExisted {
                    classification = "modified"
                    canAdopt = false
                } else {
                    classification = "conflict"
                    canAdopt = false
                }
                if !(isReplacement || isOriginal || isAbsentCreatedFile) {
                    canAdopt = false
                }
                targetSnapshots.append(RestorePreviewTargetSnapshot(
                    bundleID: record.bundleID,
                    relativePath: record.relativePath,
                    classification: classification,
                    existed: current != nil,
                    digest: current.map { WQPatchCodec.digest($0.data) },
                    mode: current?.mode,
                    identity: current?.identity
                ))
            }
            guard seenRuleIDs == Set(project.rules.map(\.id)) else {
                throw WQPatchError.legacyMigrationUnsafe
            }

            let directorySnapshots = try requiredDirectories.map { target -> LegacyRestoreDirectorySnapshot in
                guard let root = roots[target.bundleID],
                      let identity = try SecurePatchFileSystem.directoryIdentity(
                        relativePath: target.relativePath,
                        root: root
                      ) else {
                    throw WQPatchError.legacyMigrationUnsafe
                }
                return LegacyRestoreDirectorySnapshot(
                    bundleID: target.bundleID,
                    relativePath: target.relativePath,
                    identity: identity
                )
            }
            let receipt = LegacyRestorePreviewReceipt(
                projectID: project.id,
                projectDigest: applyProjectDefinitionDigest(project),
                transactionID: candidate.journal.transactionID,
                legacyRootIdentity: try SecurePatchFileSystem.directoryIdentity(at: legacyRoot),
                legacyProjectDirectoryIdentity: try SecurePatchFileSystem.directoryIdentity(at: projectDirectory),
                transactionDirectoryIdentity: try SecurePatchFileSystem.directoryIdentity(at: candidate.directory),
                journals: journals.map {
                    LegacyRestoreJournalSnapshot(
                        transactionID: $0.journal.transactionID,
                        status: $0.journal.status,
                        digest: WQPatchCodec.digest($0.snapshot.data),
                        identity: $0.snapshot.identity
                    )
                }.sorted { $0.transactionID.uuidString < $1.transactionID.uuidString },
                backups: backups.sorted { $0.name < $1.name },
                targets: targetSnapshots.sorted { $0.key < $1.key },
                directories: directorySnapshots.sorted {
                    "\($0.bundleID)\0\($0.relativePath)" < "\($1.bundleID)\0\($1.relativePath)"
                },
                roots: try rootSnapshots(roots),
                allowChangedTargets: allowChangedTargets
            )
            let state = LegacyRestoreReadState(
                receipt: receipt,
                journal: candidate.journal,
                canAdopt: canAdopt
            )
            guard result == nil else { throw WQPatchError.legacyMigrationUnsafe }
            result = state
        }
        return result
    }

    private static func legacy3105RestorePreview(
        project: WQPatchProject,
        roots: [String: URL],
        legacyBackupRoots: [URL],
        allowChangedTargets: Bool,
        installation: [String: Any],
        fileManager: FileManager
    ) throws -> [String: Any]? {
        guard !legacyBackupRoots.isEmpty else { return nil }
        let first = try readLegacy3105RestoreState(
            project: project,
            roots: roots,
            legacyBackupRoots: legacyBackupRoots,
            allowChangedTargets: allowChangedTargets,
            fileManager: fileManager
        )
        guard let first else { return nil }
#if WQPATCH_TESTING
        testAfterLegacyPreviewFirstRead?()
#endif
        let second = try readLegacy3105RestoreState(
            project: project,
            roots: roots,
            legacyBackupRoots: legacyBackupRoots,
            allowChangedTargets: allowChangedTargets,
            fileManager: fileManager
        )
        guard let second, first.receipt == second.receipt else {
            throw WQPatchError.stalePreview
        }

        let rulesByKey = Dictionary(uniqueKeysWithValues: project.rules.map {
            ("\($0.bundleID)\0\($0.relativePath)", $0)
        })
        let targets = try second.receipt.targets.map { snapshot -> [String: Any] in
            guard let rule = rulesByKey[snapshot.key] else { throw WQPatchError.legacyMigrationUnsafe }
            var target: [String: Any] = [
                "bundleID": snapshot.bundleID,
                "relativePath": snapshot.relativePath,
                "filename": rule.replacementFilename,
                "kind": "file",
                "classification": snapshot.classification,
                "previewFingerprint": snapshot.fingerprint
            ]
            if snapshot.classification == "modified" {
                target["reason"] = "The destination differs from both the patch and its recorded original."
            } else if snapshot.classification == "missing" {
                target["reason"] = "The original is available in the verified legacy backup."
            } else if snapshot.classification == "conflict" {
                target["reason"] = "The destination does not match a state safe for legacy adoption."
            }
            return target
        }
        let changed = second.receipt.targets.contains {
            $0.classification == "modified" || $0.classification == "missing"
        }
        var report = installation
        report["state"] = "legacy_requires_adoption"
        report["canRestore"] = false
        report["canAdoptLegacy"] = second.canAdopt
        report["requiresLegacyAdoption"] = true
        report["requiresChangedConfirmation"] = changed
        report["restoreScope"] = "legacy"
        report["legacyTransactionID"] = second.receipt.transactionID.uuidString
        report["legacyStatus"] = second.journal.status.rawValue
        report["legacyCreatedAt"] = second.journal.createdAt
        report["restoreDetail"] = second.canAdopt
            ? "This 3105 transaction must be adopted first. Adoption does not restore files; a new Restore preview and separate confirmation will follow."
            : "The legacy transaction or current targets do not match a state safe for adoption. No files were changed."
        report["targets"] = targets
        if second.canAdopt {
            report["legacyAdoptionToken"] = try makePreviewToken(
                kind: "legacy-adoption",
                receipt: second.receipt
            )
        }
        return report
    }

    private static func modernHistorySupersedesLegacy(
        _ history: [[String: Any]],
        transactionID: UUID,
        createdAt: Date
    ) -> Bool {
        history.contains { item in
            guard item["integrity"] as? String == "valid",
                  item["sourceRuleID"] == nil else {
                return false
            }
            let sameTransaction = item["transactionID"] as? String == transactionID.uuidString
            let modernCreatedAt = item["createdAt"] as? Date ?? .distantPast
            return sameTransaction || modernCreatedAt >= createdAt
        }
    }

    static func restorePreview(
        project: WQPatchProject,
        containerRoots: [String: URL],
        backupRoots: [URL],
        legacyBackupRoots: [URL] = [],
        allowChangedTargets: Bool = false,
        fileManager: FileManager = .default
    ) throws -> [String: Any] {
        try WQPatchCodec.validate(project)
        let installation = try inspectInstallation(
            project: project,
            containerRoots: containerRoots,
            backupRoots: backupRoots,
            fileManager: fileManager
        )
        let roots = try canonicalRoots(containerRoots, for: project.allBundleIdentifiers)
        var activeJournal: Journal?
        var activeBackupRoot: URL?
        for backupRoot in backupRoots where fileManager.fileExists(atPath: backupRoot.path) {
            let candidate = try SecurePatchFileSystem.withReadTransactionLock(at: backupRoot) {
                try self.activeJournal(
                    projectID: project.id,
                    backupRoot: backupRoot,
                    fileManager: fileManager
                )
            }
            if let candidate {
                guard activeJournal == nil else { throw WQPatchError.recoveryRequired }
                activeJournal = candidate
                activeBackupRoot = backupRoot
            }
        }

        guard var journal = activeJournal, let backupRoot = activeBackupRoot else {
            let history = try backupRoots.flatMap { root in
                try backupInventory(
                    projectID: project.id,
                    projectName: project.name,
                    packagePath: "",
                    backupRoots: [root],
                    fileManager: fileManager
                )
            }
            if let legacyReport = try legacy3105RestorePreview(
                project: project,
                roots: roots,
                legacyBackupRoots: legacyBackupRoots,
                allowChangedTargets: allowChangedTargets,
                installation: installation,
                fileManager: fileManager
            ) {
                guard let legacyTransactionID = UUID(
                    uuidString: legacyReport["legacyTransactionID"] as? String ?? ""
                ) else {
                    throw WQPatchError.recoveryRequired
                }
                let legacyCreatedAt = legacyReport["legacyCreatedAt"] as? Date ?? .distantPast
                if !modernHistorySupersedesLegacy(
                    history,
                    transactionID: legacyTransactionID,
                    createdAt: legacyCreatedAt
                ) {
                    return legacyReport
                }
            }
            let hasRestoredTransaction = history.contains {
                $0["integrity"] as? String == "valid"
                    && $0["status"] as? String == Status.restored.rawValue
            }
            var report = installation
            report["state"] = hasRestoredTransaction
                ? "restored"
                : ((installation["state"] as? String) ?? "not_installed")
            report["canRestore"] = false
            report["requiresChangedConfirmation"] = false
            report["restoreScope"] = history.contains {
                $0["integrity"] as? String == "valid"
                    && $0["sourceRuleID"] != nil
                    && ["applied", "restoring"].contains($0["status"] as? String ?? "")
            } ? "individual" : "none"
            if report["restoreScope"] as? String == "individual" {
                report["restoreDetail"] = "Restore the individually applied rules from Patch Files."
            } else {
                report["restoreDetail"] = hasRestoredTransaction
                    ? "This patch has already been restored."
                    : "No valid whole-patch transaction is available to restore."
            }
            report["targets"] = [[String: Any]]()
            return report
        }

        let bundleIDs = try journalBundleIdentifiers(journal)
        guard Set(bundleIDs) == Set(project.allBundleIdentifiers),
              journal.projectID == project.id else {
            throw WQPatchError.recoveryRequired
        }
        var journalRoots = try rootsForJournal(journal, suppliedRoots: roots)
        guard journalRoots.count == roots.count else { throw WQPatchError.recoveryRequired }
        try validateJournalContents(journal, bundleIDs: bundleIDs)
        guard journal.records.count == project.rules.count else {
            throw WQPatchError.recoveryRequired
        }
        var records = Dictionary(uniqueKeysWithValues: journal.records.map { ($0.ruleID, $0) })
        guard project.rules.allSatisfy({ rule in
            guard let record = records[rule.id] else { return false }
            return (record.bundleID ?? journal.bundleID) == rule.bundleID
                && record.relativePath == rule.relativePath
                && record.replacementDigest == WQPatchCodec.digest(rule.replacementData)
        }) else {
            throw WQPatchError.recoveryRequired
        }

        let inventory = try backupInventory(
            projectID: project.id,
            projectName: project.name,
            packagePath: "",
            backupRoots: [backupRoot],
            fileManager: fileManager
        )
        guard inventory.contains(where: {
            $0["transactionID"] as? String == journal.transactionID.uuidString
                && $0["integrity"] as? String == "valid"
                && ["prepared", "applying", "applied", "restoring"].contains($0["status"] as? String ?? "")
        }) else {
            throw WQPatchError.recoveryRequired
        }

        if journal.status == .applied || journal.status == .restoring {
            try verifyDirectoryPlan(journal, roots: journalRoots, allowRemovedOwned: true)
        }

        let previewState = try SecurePatchFileSystem.withReadTransactionLock(at: backupRoot) {
            guard let latestJournal = try Self.activeJournal(
                projectID: project.id,
                backupRoot: backupRoot,
                fileManager: fileManager
            ), latestJournal.transactionID == journal.transactionID,
               latestJournal.projectID == project.id else {
                throw WQPatchError.stalePreview
            }
            let latestBundleIDs = try journalBundleIdentifiers(latestJournal)
            guard Set(latestBundleIDs) == Set(project.allBundleIdentifiers) else {
                throw WQPatchError.recoveryRequired
            }
            try validateJournalContents(latestJournal, bundleIDs: latestBundleIDs)
            guard latestJournal.records.count == project.rules.count else {
                throw WQPatchError.recoveryRequired
            }
            let latestRecords = Dictionary(uniqueKeysWithValues: latestJournal.records.map { ($0.ruleID, $0) })
            guard project.rules.allSatisfy({ rule in
                guard let record = latestRecords[rule.id] else { return false }
                return (record.bundleID ?? latestJournal.bundleID) == rule.bundleID
                    && record.relativePath == rule.relativePath
                    && record.replacementDigest == WQPatchCodec.digest(rule.replacementData)
            }) else {
                throw WQPatchError.recoveryRequired
            }
            let latestRoots = try rootsForJournal(latestJournal, suppliedRoots: roots)
            let latestEvaluation = try currentRestorePreviewReceipt(
                projectID: project.id,
                journal: latestJournal,
                journalFileURL: journalURL(for: latestJournal, backupRoot: backupRoot),
                transactionDirectory: journalURL(for: latestJournal, backupRoot: backupRoot)
                    .deletingLastPathComponent(),
                roots: latestRoots,
                allowChangedTargets: allowChangedTargets
            )
            return (latestJournal, latestRoots, latestRecords, latestEvaluation.receipt)
        }
        journal = previewState.0
        journalRoots = previewState.1
        records = previewState.2
        let previewReceipt = previewState.3
        var targets: [[String: Any]] = []
        for rule in project.rules {
            guard records[rule.id] != nil,
                  let snapshot = previewReceipt.targets.first(where: {
                      $0.bundleID == rule.bundleID && $0.relativePath == rule.relativePath
                  }) else {
                throw WQPatchError.recoveryRequired
            }
            var item: [String: Any] = [
                "bundleID": rule.bundleID,
                "relativePath": rule.relativePath,
                "filename": rule.replacementFilename,
                "kind": "file",
                "classification": snapshot.classification,
                "previewFingerprint": snapshot.fingerprint
            ]
            switch snapshot.classification {
            case "conflict":
                item["reason"] = journal.status == .prepared || journal.status == .applying
                    ? "An interrupted Apply changed this target outside the journaled original or replacement state."
                    : "A patch-created file changed after Apply and has no original backup to restore safely."
            case "modified":
                item["reason"] = "The destination differs from both the patch and its recorded original."
            case "missing":
                item["reason"] = "The original file can be restored from its verified backup."
            default:
                break
            }
            targets.append(item)
        }
        let changed = previewReceipt.targets.contains { $0.classification == "modified" }
        let conflicted = previewReceipt.targets.contains { $0.classification == "conflict" }

        let state: String
        if journal.status == .prepared || journal.status == .applying {
            state = "failed"
        } else if journal.status == .restoring {
            state = changed ? "modified" : "partially_applied"
        } else if conflicted {
            state = WQPatchInstallationState.recoveryRequired.rawValue
        } else if changed {
            state = WQPatchInstallationState.modified.rawValue
        } else if !previewReceipt.targets.isEmpty
            && previewReceipt.targets.allSatisfy({ $0.classification == "already_restored" }) {
            state = "restored"
        } else if previewReceipt.targets.contains(where: {
            $0.classification == "already_restored" || $0.classification == "missing"
        }) {
            state = WQPatchInstallationState.partiallyApplied.rawValue
        } else {
            state = (installation["state"] as? String) ?? WQPatchInstallationState.installed.rawValue
        }
        let active = journal.status == .prepared || journal.status == .applying
            || journal.status == .applied || journal.status == .restoring
        let canRestore = active && !conflicted
            && (journal.status != .applied || targets.contains {
                ["patched", "modified", "missing"].contains($0["classification"] as? String ?? "")
            })
        var report = installation
        report["state"] = state
        report["canRestore"] = canRestore
        report["requiresChangedConfirmation"] = changed
        report["restoreScope"] = "whole"
        let restoreDetail = conflicted
            ? "At least one target is unsafe or cannot be inspected."
            : (changed
                ? "Some targets changed after Apply. Restore will replace those contents with verified originals."
                : "The active journal and required backups are valid.")
        report["restoreDetail"] = journal.legacySource == true
            ? "\(restoreDetail) This transaction was adopted from 3105; legacy-created directories are preserved because their ownership cannot be proven."
            : restoreDetail
        report["targets"] = targets
        if canRestore {
            let latestReceipt = try SecurePatchFileSystem.withReadTransactionLock(at: backupRoot) {
                guard let latestJournal = try Self.activeJournal(
                    projectID: project.id,
                    backupRoot: backupRoot,
                    fileManager: fileManager
                ), latestJournal.transactionID == journal.transactionID else {
                    throw WQPatchError.stalePreview
                }
                return try currentRestorePreviewReceipt(
                    projectID: project.id,
                    journal: latestJournal,
                    journalFileURL: journalURL(for: latestJournal, backupRoot: backupRoot),
                    transactionDirectory: journalURL(for: latestJournal, backupRoot: backupRoot)
                        .deletingLastPathComponent(),
                    roots: try rootsForJournal(latestJournal, suppliedRoots: roots),
                    allowChangedTargets: allowChangedTargets
                ).receipt
            }
            guard latestReceipt == previewReceipt else { throw WQPatchError.stalePreview }
            report["previewToken"] = try makeRestorePreviewToken(previewReceipt)
        }
        return report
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
        let root = try SecurePatchFileSystem.canonicalRoot(
            containerRoot,
            forBundleIdentifier: rule.bundleID
        )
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
        restoreDiagnostics: Bool = false,
        expectedRestorePreview: RestorePreviewReceipt? = nil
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
            if isLegacyMigrationStagingName(directory.lastPathComponent) {
            guard values.isDirectory == true, values.isSymbolicLink != true else {
                throw WQPatchError.recoveryRequired
            }
            restoreTrace("Preserving abandoned legacy migration staging \(directory.lastPathComponent)")
            continue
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
            if let expectedRestorePreview,
               journal.sourceRuleID == sourceRuleID,
               journal.transactionID != expectedRestorePreview.transactionID {
                switch journal.status {
                case .prepared, .applying, .applied, .restoring:
                    throw WQPatchError.stalePreview
                case .restored, .rolledBack:
                    break
                }
            }
            let previewReceiptForJournal: RestorePreviewReceipt?
            if let expectedRestorePreview,
               expectedRestorePreview.transactionID == journal.transactionID {
                let journalMatchesPreview = try restorePreviewJournalMatches(
                    expectedRestorePreview,
                    backupRoot: backupRoot
                )
                guard journalMatchesPreview else { throw WQPatchError.stalePreview }
                previewReceiptForJournal = expectedRestorePreview
            } else {
                previewReceiptForJournal = nil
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
                    let confirmedBackup = previewReceiptForJournal?.backups.first {
                        $0.name == backupName
                    }
                    if previewReceiptForJournal != nil, confirmedBackup == nil {
                        throw WQPatchError.stalePreview
                    }
                    let backupSnapshot: SecurePatchFileSystem.FileSnapshot
                    do {
                        backupSnapshot = try restoreTraceStep(
                            "read original backup for \(record.relativePath)",
                            enabled: restoreDiagnostics
                        ) {
                            try SecurePatchFileSystem.readSupportFile(
                                name: backupName,
                                directory: directory,
                                expectedDirectoryIdentity: previewReceiptForJournal?.transactionDirectoryIdentity
                            )
                        }
                    } catch let error as WQPatchError {
                        if previewReceiptForJournal != nil {
                            switch error {
                            case .recoveryRequired:
                                throw WQPatchError.stalePreview
                            default:
                                break
                            }
                        }
                        throw error
                    }
                    let backupDigest = WQPatchCodec.digest(backupSnapshot.data)
                    if let confirmedBackup,
                       (backupSnapshot.identity != confirmedBackup.identity
                           || backupDigest != confirmedBackup.digest) {
                        throw WQPatchError.stalePreview
                    }
                    let backupMatches = backupDigest == expectedDigest
                    if restoreDiagnostics {
                        restoreTrace(
                            "ORIGINAL BACKUP VALIDATION: path=\(record.relativePath) " +
                                "bytes=\(backupSnapshot.data.count) digestMatches=\(backupMatches)"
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
                    let recoveryExisted = record.recoveryExisted ?? (record.recoveryFile != nil)
                    if !recoveryExisted {
                        guard record.recoveryFile == nil,
                              record.recoveryMode == nil,
                              record.recoveryDigest == nil else {
                            if restoreDiagnostics {
                                restoreTrace("CONDITION FAIL: absent recovery snapshot has file metadata for \(record.relativePath)")
                            }
                            throw WQPatchError.recoveryRequired
                        }
                        continue
                    }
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
                    let expectedDigest = record.recoveryDigest ?? record.replacementDigest
                    let recoveryDigestMatches = WQPatchCodec.digest(recoveryData) == expectedDigest
                    let recoveryModeMatches = record.recoveryDigest != nil
                        || recoveryMode == record.replacementMode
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
                    expectedCurrentIdentity: current?.identity,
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
                    expectedMode: record.replacementMode,
                    expectedIdentity: current.identity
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
            let current = try SecurePatchFileSystem.readFile(
                relativePath: record.relativePath,
                root: rootURL,
                allowMissing: true
            )
            let recoveryExisted = record.recoveryExisted ?? (record.recoveryFile != nil)
            if recoveryExisted {
                guard let recoveryFile = record.recoveryFile,
                      let recoveryMode = record.recoveryMode else {
                    restoreTrace("CONDITION FAIL: interrupted Restore lacks recovery file for \(recordLabel)")
                    throw WQPatchError.recoveryRequired
                }
                let restoredCurrent = try restoreTraceStep(
                    "read rollback snapshot \(recoveryFile)",
                    includeErrorDetails: false
                ) {
                    try readSupportFile(name: recoveryFile, directory: recoveryDirectory)
                }
                let expectedDigest = record.recoveryDigest ?? record.replacementDigest
                guard WQPatchCodec.digest(restoredCurrent) == expectedDigest else {
                    throw WQPatchError.recoveryRequired
                }
                if let current {
                    let currentDigest = WQPatchCodec.digest(current.data)
                    let isOriginal = record.originalDigest.map { $0 == currentDigest } == true
                        && record.originalMode.map { $0 == current.mode } == true
                    let isReplacement = currentDigest == record.replacementDigest
                        && current.mode == record.replacementMode
                    guard isOriginal || isReplacement || currentDigest == expectedDigest else {
                        restoreTrace(
                            "CONDITION FAIL: rollback current target differs from the original, replacement, " +
                                "and authenticated recovery snapshot \(recordLabel)"
                        )
                        throw WQPatchError.targetModified
                    }
                }
                try SecurePatchFileSystem.atomicReplace(
                    restoredCurrent,
                    relativePath: record.relativePath,
                    root: rootURL,
                    expectedCurrentDigest: current.map { WQPatchCodec.digest($0.data) },
                    expectedAbsent: current == nil,
                    expectedCurrentMode: current?.mode,
                    expectedCurrentIdentity: current?.identity,
                    mode: recoveryMode
                )
                let restored = try SecurePatchFileSystem.readFile(
                    relativePath: record.relativePath,
                    root: rootURL,
                    allowMissing: false
                )
                guard restored.map({ WQPatchCodec.digest($0.data) == expectedDigest
                    && $0.mode == recoveryMode }) == true else {
                    throw WQPatchError.recoveryRequired
                }
            } else if let current {
                let currentDigest = WQPatchCodec.digest(current.data)
                let isOriginal = record.originalDigest.map { $0 == currentDigest } == true
                    && record.originalMode.map { $0 == current.mode } == true
                let isReplacement = currentDigest == record.replacementDigest
                    && current.mode == record.replacementMode
                guard isOriginal || isReplacement else {
                    throw WQPatchError.targetModified
                }
                try SecurePatchFileSystem.removeFile(
                    relativePath: record.relativePath,
                    root: rootURL,
                    expectedDigest: currentDigest,
                    expectedMode: current.mode,
                    expectedIdentity: current.identity
                )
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
                journal.records[index].recoveryDigest = nil
                journal.records[index].recoveryExisted = nil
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
                  !bundleID.hasPrefix("systemgroup."),
                  let supplied = suppliedRoots[bundleID] else {
                throw WQPatchError.invalidBundle
            }
            let root = try SecurePatchFileSystem.canonicalRoot(
                supplied,
                forBundleIdentifier: bundleID
            )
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
        restoreDiagnostics: Bool = false,
        expectedRestorePreview: RestorePreviewReceipt? = nil
    ) throws -> Journal? {
        guard let receipt = try validatedActiveReceiptLocked(
            projectID: projectID,
            sourceRuleID: sourceRuleID,
            backupRoot: backupRoot,
            fileManager: fileManager,
            restoreDiagnostics: restoreDiagnostics,
            expectedRestorePreview: expectedRestorePreview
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

    private static func isLegacyMigrationStagingName(_ name: String) -> Bool {
        guard name.hasPrefix(legacyMigrationStagingPrefix) else { return false }
        return UUID(uuidString: String(name.dropFirst(legacyMigrationStagingPrefix.count))) != nil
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

enum SecurePatchFileSystem {
    struct FileStamp: Equatable {
        let size: Int64
        let mode: UInt16
        let modificationSeconds: Int64
        let modificationNanoseconds: Int64
        let changeSeconds: Int64
        let changeNanoseconds: Int64

        init(_ info: stat) {
            size = Int64(info.st_size)
            mode = UInt16(info.st_mode & 0o7777)
            modificationSeconds = Int64(info.st_mtimespec.tv_sec)
            modificationNanoseconds = Int64(info.st_mtimespec.tv_nsec)
            changeSeconds = Int64(info.st_ctimespec.tv_sec)
            changeNanoseconds = Int64(info.st_ctimespec.tv_nsec)
        }
    }

    struct FileSnapshot: Equatable {
        let data: Data
        let mode: UInt16
        let identity: WQPatchFileIdentity
        let stamp: FileStamp?

        init(
            data: Data,
            mode: UInt16,
            identity: WQPatchFileIdentity,
            stamp: FileStamp? = nil
        ) {
            self.data = data
            self.mode = mode
            self.identity = identity
            self.stamp = stamp
        }
    }

    private static let directoryFlags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
    private static let readFlags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW

    static func canonicalRoot(_ url: URL, forBundleIdentifier bundleID: String) throws -> URL {
        try canonicalRoot(
            url,
            forBundleIdentifier: bundleID,
            isAppGroup: bundleID.hasPrefix("group.")
        )
    }

    static func canonicalRoot(
        _ url: URL,
        forBundleIdentifier bundleID: String,
        isAppGroup: Bool
    ) throws -> URL {
        guard try WQPatchCodec.canonicalBundle(bundleID) == bundleID,
              !bundleID.hasPrefix("systemgroup."),
              isAppGroup == bundleID.hasPrefix("group.") else {
            throw WQPatchError.invalidBundle
        }
        guard url.isFileURL,
              url.path.hasPrefix("/") else {
            throw WQPatchError.invalidBundle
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
        let appGroupMarker = ["private", "var", "mobile", "Containers", "Shared", "AppGroup"]
        func hasContainerShape(_ marker: [String]) -> Bool {
            components.count == marker.count + 2
                && Array(components.suffix(marker.count + 2).dropLast().dropFirst()) == marker
                && UUID(uuidString: components.last ?? "") != nil
        }
        let permitted = isAppGroup
            ? hasContainerShape(appGroupMarker)
            : hasContainerShape(applicationMarker)
        guard permitted else {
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

    static func directoryIdentity(at url: URL) throws -> WQPatchDirectoryIdentity {
        let fd = open(url.path, directoryFlags)
        guard fd >= 0 else { throw WQPatchError.recoveryRequired }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0,
              info.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
            throw WQPatchError.recoveryRequired
        }
        return WQPatchDirectoryIdentity(device: UInt64(info.st_dev), inode: UInt64(info.st_ino))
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

    static func withReadTransactionLock<T>(at directory: URL, operation: () throws -> T) throws -> T {
        let directoryFD = open(directory.path, directoryFlags)
        guard directoryFD >= 0 else {
            if errno == ENOENT || errno == ENOTDIR { return try operation() }
            throw WQPatchError.recoveryRequired
        }
        let lockFD = "transactions.lock".withCString {
            openat(directoryFD, $0, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        }
        let lockError = errno
        close(directoryFD)
        guard lockFD >= 0 else {
            if lockError == ENOENT { return try operation() }
            throw WQPatchError.recoveryRequired
        }
        defer { close(lockFD) }

        var info = stat()
        guard fstat(lockFD, &info) == 0,
              info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG) else {
            throw WQPatchError.recoveryRequired
        }
        while flock(lockFD, LOCK_SH) != 0 {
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
            return FileSnapshot(
                data: data,
                mode: UInt16(opened.st_mode & 0o7777),
                identity: WQPatchFileIdentity(device: UInt64(opened.st_dev), inode: UInt64(opened.st_ino))
            )
        }
    }

    static func digestFile(relativePath: String, root: URL) throws -> Data? {
        try readFile(relativePath: relativePath, root: root, allowMissing: true).map {
            WQPatchCodec.digest($0.data)
        }
    }

    // Darwin renameatx_np resolves its source by name; RENAME_EXCL protects
    // only the destination and cannot bind the source to a previously checked
    // inode. Reverse quarantine restoration therefore uses a verified open
    // descriptor and an atomic no-overwrite clone, leaving the source intact.
    private static func renameExclusively(parent: Int32, from: String, to: String) -> Int32 {
        renameExclusively(fromParent: parent, from: from, toParent: parent, to: to)
    }

    private static func renameExclusively(
        fromParent: Int32,
        from: String,
        toParent: Int32,
        to: String
    ) -> Int32 {
        let result = from.withCString { fromName in
            to.withCString { toName in
                renameatx_np(fromParent, fromName, toParent, toName, UInt32(RENAME_EXCL))
            }
        }
        let renameError = errno
        return result == 0 ? 0 : renameError
    }

    private static func syncDirectory(_ fd: Int32) -> Int32 {
#if WQPATCH_TESTING
        if let injectedError = WQPatchTransaction.testNextDirectorySyncError {
            WQPatchTransaction.testNextDirectorySyncError = nil
            return injectedError
        }
#endif
        guard fsync(fd) != 0 else { return 0 }
        return errno
    }

    static func renameDirectoryExclusively(from: URL, to: URL) throws {
        let source = from.standardizedFileURL
        let destination = to.standardizedFileURL
        let parent = source.deletingLastPathComponent()
        guard parent == destination.deletingLastPathComponent(),
              source.lastPathComponent != destination.lastPathComponent,
              !source.lastPathComponent.contains("/"),
              !destination.lastPathComponent.contains("/") else {
            throw WQPatchError.recoveryRequired
        }
        let parentFD = open(parent.path, directoryFlags)
        guard parentFD >= 0 else { throw WQPatchError.recoveryRequired }
        defer { close(parentFD) }

        var before = stat()
        guard source.lastPathComponent.withCString({
            fstatat(parentFD, $0, &before, AT_SYMLINK_NOFOLLOW)
        }) == 0,
              before.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
            throw WQPatchError.recoveryRequired
        }
#if WQPATCH_TESTING
        do {
            try WQPatchTransaction.testBeforeDirectoryRename?(
                parentFD,
                source.lastPathComponent,
                destination.lastPathComponent
            )
        } catch {
            throw WQPatchError.recoveryRequired
        }
#endif
        let renameError = renameExclusively(
            fromParent: parentFD,
            from: source.lastPathComponent,
            toParent: parentFD,
            to: destination.lastPathComponent
        )
        guard renameError == 0 else { throw WQPatchError.recoveryRequired }

        var after = stat()
        guard destination.lastPathComponent.withCString({
            fstatat(parentFD, $0, &after, AT_SYMLINK_NOFOLLOW)
        }) == 0,
              after.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR),
              before.st_dev == after.st_dev,
              before.st_ino == after.st_ino else {
            throw WQPatchError.recoveryRequired
        }
#if WQPATCH_TESTING
        do {
            try WQPatchTransaction.testAfterDirectoryRename?(
                parentFD,
                source.lastPathComponent,
                destination.lastPathComponent
            )
        } catch {
            throw WQPatchError.recoveryRequired
        }
#endif
        guard syncDirectory(parentFD) == 0 else { throw WQPatchError.recoveryRequired }
    }

    private static func fileIdentityAt(parent: Int32, name: String) -> WQPatchFileIdentity? {
        var info = stat()
        let result = name.withCString { fstatat(parent, $0, &info, AT_SYMLINK_NOFOLLOW) }
        guard result == 0, info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG) else { return nil }
        return WQPatchFileIdentity(device: UInt64(info.st_dev), inode: UInt64(info.st_ino))
    }

    private static func preserveQuarantinedEntryAtLeaf(
        parent: Int32,
        quarantine: String,
        leaf: String,
        expected: FileSnapshot
    ) -> Bool {
        guard let snapshot = try? readAt(parent: parent, leaf: quarantine) else {
            traceAtomicReplace(
                "QUARANTINE PRESERVATION FAILED: could not read \(quarantine) for \(leaf)"
            )
            return false
        }
        let digest = WQPatchCodec.digest(snapshot.data)
        traceAtomicReplace(
            "QUARANTINE PRESERVATION START: leaf=\(leaf) quarantine=\(quarantine) " +
                "expectedIdentity=\(expected.identity.device):\(expected.identity.inode) " +
                "expectedBytes=\(expected.data.count) " +
                "expectedDigest=\(WQPatchCodec.digest(expected.data).base64EncodedString()) " +
                "identity=\(snapshot.identity.device):\(snapshot.identity.inode) " +
                "bytes=\(snapshot.data.count) digest=\(digest.base64EncodedString())"
        )
        let restored = restoreQuarantineEntry(
            parent: parent,
            quarantine: quarantine,
            leaf: leaf,
            identity: snapshot.identity,
            expectedDigest: digest,
            expectedMode: snapshot.mode
        )
        traceAtomicReplace(
            "QUARANTINE PRESERVATION \(restored ? "PASS" : "FAIL"): leaf=\(leaf) " +
                "quarantine=\(quarantine)"
        )
        return restored
    }

    private static func restoreQuarantineEntry(
        parent: Int32,
        quarantine: String,
        leaf: String,
        identity: WQPatchFileIdentity,
        expectedDigest: Data,
        expectedMode: UInt16
    ) -> Bool {
        guard !quarantine.isEmpty, !quarantine.contains("/"), !quarantine.contains("\\"),
              !leaf.isEmpty, !leaf.contains("/"), !leaf.contains("\\") else {
            return false
        }
        let sourceFD = quarantine.withCString { openat(parent, $0, readFlags) }
        guard sourceFD >= 0 else { return false }
        defer { close(sourceFD) }

        var opened = stat()
        guard fstat(sourceFD, &opened) == 0,
              opened.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
              WQPatchFileIdentity(device: UInt64(opened.st_dev), inode: UInt64(opened.st_ino)) == identity,
              UInt16(opened.st_mode & 0o7777) == expectedMode else {
            return false
        }
        let contents: Data
        do {
            contents = try readAll(sourceFD)
        } catch {
            return false
        }
        var afterRead = stat()
        guard fstat(sourceFD, &afterRead) == 0,
              afterRead.st_dev == opened.st_dev,
              afterRead.st_ino == opened.st_ino,
              afterRead.st_size == opened.st_size,
              afterRead.st_mtimespec.tv_sec == opened.st_mtimespec.tv_sec,
              afterRead.st_mtimespec.tv_nsec == opened.st_mtimespec.tv_nsec,
              afterRead.st_ctimespec.tv_sec == opened.st_ctimespec.tv_sec,
              afterRead.st_ctimespec.tv_nsec == opened.st_ctimespec.tv_nsec,
              UInt16(afterRead.st_mode & 0o7777) == expectedMode,
              Int64(contents.count) == Int64(opened.st_size),
              WQPatchCodec.digest(contents) == expectedDigest else {
            return false
        }

        func sourceStillMatches() -> Bool {
            var descriptorInfo = stat()
            guard fstat(sourceFD, &descriptorInfo) == 0,
                  descriptorInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
                  descriptorInfo.st_dev == opened.st_dev,
                  descriptorInfo.st_ino == opened.st_ino,
                  descriptorInfo.st_size == opened.st_size,
                  descriptorInfo.st_mtimespec.tv_sec == opened.st_mtimespec.tv_sec,
                  descriptorInfo.st_mtimespec.tv_nsec == opened.st_mtimespec.tv_nsec,
                  descriptorInfo.st_ctimespec.tv_sec == opened.st_ctimespec.tv_sec,
                  descriptorInfo.st_ctimespec.tv_nsec == opened.st_ctimespec.tv_nsec,
                  UInt16(descriptorInfo.st_mode & 0o7777) == expectedMode else {
                return false
            }
            do {
                guard let namedSnapshot = try readAt(parent: parent, leaf: quarantine),
                      namedSnapshot.identity == identity,
                      namedSnapshot.mode == expectedMode,
                      WQPatchCodec.digest(namedSnapshot.data) == expectedDigest else {
                    return false
                }
                return true
            } catch {
                return false
            }
        }

        var beforeClone = stat()
        guard fstat(sourceFD, &beforeClone) == 0,
              beforeClone.st_dev == opened.st_dev,
              beforeClone.st_ino == opened.st_ino,
              beforeClone.st_size == opened.st_size,
              beforeClone.st_mtimespec.tv_sec == opened.st_mtimespec.tv_sec,
              beforeClone.st_mtimespec.tv_nsec == opened.st_mtimespec.tv_nsec,
              beforeClone.st_ctimespec.tv_sec == opened.st_ctimespec.tv_sec,
              beforeClone.st_ctimespec.tv_nsec == opened.st_ctimespec.tv_nsec,
              UInt16(beforeClone.st_mode & 0o7777) == expectedMode else {
            return false
        }
#if WQPATCH_TESTING
        WQPatchTransaction.testBeforeRestoreQuarantineClone?(parent, quarantine, leaf)
#endif
        traceAtomicReplace(
            "QUARANTINE CLONE SOURCE REVALIDATION START: quarantine=\(quarantine) leaf=\(leaf)"
        )
        guard sourceStillMatches() else {
            traceAtomicReplace(
                "QUARANTINE CLONE SOURCE REVALIDATION FAILED: quarantine=\(quarantine) leaf=\(leaf)"
            )
            return false
        }

        let staging = ".wqpatch-replace-\(UUID().uuidString)"
        traceAtomicReplace(
            "QUARANTINE CLONE STAGE START: source=\(quarantine) staging=\(staging)"
        )
        guard fclonefileat(sourceFD, parent, staging, UInt32(CLONE_ACL)) == 0 else {
            traceAtomicReplace(
                "QUARANTINE CLONE STAGE FAILED: source=\(quarantine) staging=\(staging)"
            )
            return false
        }

        func discardStagingIfSourceRetainsItsContents(_ staged: FileSnapshot) {
            let stagedDigest = WQPatchCodec.digest(staged.data)
            let stagedIsAuthenticated = staged.mode == expectedMode && stagedDigest == expectedDigest
            let sourceRetainsStagedContents: Bool
            if let retained = try? readAt(parent: parent, leaf: quarantine) {
                sourceRetainsStagedContents = retained.data == staged.data && retained.mode == staged.mode
            } else {
                sourceRetainsStagedContents = false
            }
            guard stagedIsAuthenticated || sourceRetainsStagedContents else { return }
            _ = unlinkVerified(
                parent: parent,
                name: staging,
                identity: staged.identity,
                expectedDigest: stagedDigest,
                expectedMode: staged.mode
            )
        }

        let staged: FileSnapshot
        do {
            guard let snapshot = try readAt(parent: parent, leaf: staging) else {
                return false
            }
            staged = snapshot
        } catch {
            return false
        }
        guard staged.mode == expectedMode,
              WQPatchCodec.digest(staged.data) == expectedDigest,
              sourceStillMatches() else {
            traceAtomicReplace(
                "QUARANTINE CLONE STAGE VALIDATION FAILED: source=\(quarantine) staging=\(staging)"
            )
            discardStagingIfSourceRetainsItsContents(staged)
            return false
        }

        let installError = renameExclusively(
            fromParent: parent,
            from: staging,
            toParent: parent,
            to: leaf
        )
        traceAtomicReplace(
            "QUARANTINE CLONE STAGE INSTALL: staging=\(staging) leaf=\(leaf) errno=\(installError)"
        )
        guard installError == 0 else {
            discardStagingIfSourceRetainsItsContents(staged)
            return false
        }
        do {
            guard let restored = try readAt(parent: parent, leaf: leaf),
                  restored.mode == expectedMode,
                  WQPatchCodec.digest(restored.data) == expectedDigest,
                  sourceStillMatches() else {
                return false
            }
        } catch {
            return false
        }
        guard syncDirectory(parent) == 0 else { return false }
#if WQPATCH_TESTING
        WQPatchTransaction.testAfterRestoreQuarantineClone?(parent, quarantine, leaf)
#endif
        return true
    }

    private static func traceAtomicReplace(_ message: String) {
#if WQPATCH_TESTING
        FileHandle.standardError.write(Data("RESTORE TRACE: FINAL REPLACE: \(message)\n".utf8))
#endif
    }

    /// Unlinks only if the name still denotes the exact verified inode.
    private static func unlinkVerified(
        parent: Int32,
        name: String,
        identity: WQPatchFileIdentity,
        expectedDigest: Data,
        expectedMode: UInt16
    ) -> Bool {
        guard !name.isEmpty, !name.contains("/"), !name.contains("\\") else { return false }
        let quarantineDirectory = ".wqpatch-unlink-\(UUID().uuidString)"
        guard quarantineDirectory.withCString({
            mkdirat(parent, $0, mode_t(0o700))
        }) == 0 else {
            return false
        }
        let quarantineFD = quarantineDirectory.withCString {
            openat(parent, $0, directoryFlags)
        }
        guard quarantineFD >= 0 else {
            _ = quarantineDirectory.withCString { unlinkat(parent, $0, AT_REMOVEDIR) }
            return false
        }
        var directoryOpen = true
        defer {
            if directoryOpen { close(quarantineFD) }
        }
        guard fchmod(quarantineFD, mode_t(0o700)) == 0,
              syncDirectory(parent) == 0 else {
            close(quarantineFD)
            directoryOpen = false
            _ = quarantineDirectory.withCString { unlinkat(parent, $0, AT_REMOVEDIR) }
            return false
        }

        func restoreEntry() -> Bool {
            let restoreError = renameExclusively(
                fromParent: quarantineFD,
                from: "entry",
                toParent: parent,
                to: name
            )
            guard restoreError == 0 else { return false }
            return syncDirectory(quarantineFD) == 0 && syncDirectory(parent) == 0
        }

        let moveError = renameExclusively(
            fromParent: parent,
            from: name,
            toParent: quarantineFD,
            to: "entry"
        )
        guard moveError == 0 else {
            close(quarantineFD)
            directoryOpen = false
            _ = quarantineDirectory.withCString { unlinkat(parent, $0, AT_REMOVEDIR) }
            return false
        }
        guard syncDirectory(parent) == 0, syncDirectory(quarantineFD) == 0 else {
            _ = restoreEntry()
            return false
        }

        let entryFD = "entry".withCString { openat(quarantineFD, $0, readFlags) }
        guard entryFD >= 0 else {
            _ = restoreEntry()
            return false
        }
        var openedInfo = stat()
        let openedMatches = fstat(entryFD, &openedInfo) == 0
            && openedInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG)
            && WQPatchFileIdentity(
                device: UInt64(openedInfo.st_dev),
                inode: UInt64(openedInfo.st_ino)
            ) == identity
        guard openedMatches else {
            close(entryFD)
            _ = restoreEntry()
            return false
        }
#if WQPATCH_TESTING
        WQPatchTransaction.testBeforeUnlinkVerified?(quarantineFD, "entry")
#endif
        guard flock(entryFD, LOCK_EX | LOCK_NB) == 0 else {
            close(entryFD)
            _ = restoreEntry()
            return false
        }
        let latest: FileSnapshot?
        do {
            latest = try readAt(parent: quarantineFD, leaf: "entry")
        } catch {
            close(entryFD)
            _ = restoreEntry()
            return false
        }
        var finalInfo = stat()
        let finalDescriptorMatches = fstat(entryFD, &finalInfo) == 0
            && finalInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG)
            && WQPatchFileIdentity(
                device: UInt64(finalInfo.st_dev),
                inode: UInt64(finalInfo.st_ino)
            ) == identity
            && UInt16(finalInfo.st_mode & 0o7777) == expectedMode
        guard let latest,
              latest.identity == identity,
              latest.mode == expectedMode,
              WQPatchCodec.digest(latest.data) == expectedDigest,
              finalDescriptorMatches,
              fileIdentityAt(parent: quarantineFD, name: "entry") == identity else {
            close(entryFD)
            _ = restoreEntry()
            return false
        }
        let unlinkResult = "entry".withCString { unlinkat(quarantineFD, $0, 0) }
        let unlinkError = errno
        close(entryFD)
        guard unlinkResult == 0, syncDirectory(quarantineFD) == 0 else {
            if unlinkResult != 0, unlinkError == EINTR {
                _ = restoreEntry()
            }
            return false
        }

        close(quarantineFD)
        directoryOpen = false
        guard quarantineDirectory.withCString({ unlinkat(parent, $0, AT_REMOVEDIR) }) == 0,
              syncDirectory(parent) == 0 else {
            return false
        }
        return true
    }

    static func atomicReplace(
        _ data: Data,
        relativePath: String,
        root: URL,
        expectedCurrentDigest: Data?,
        expectedAbsent: Bool,
        expectedCurrentMode: UInt16?,
        expectedCurrentIdentity: WQPatchFileIdentity? = nil,
        mode: UInt16
    ) throws {
        let path = try WQPatchCodec.canonicalRelative(relativePath)
        try withParent(path, root: root, createParents: true) { parent, leaf in
            let temporary = ".wqpatch-\(UUID().uuidString)"
            let fd = temporary.withCString {
                openat(parent, $0, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode_t(mode))
            }
            guard fd >= 0 else { throw WQPatchError.applyFailed }
            defer { close(fd) }
            var temporaryInfo = stat()
            let hasTemporaryIdentity = fstat(fd, &temporaryInfo) == 0
            let temporaryIdentity = hasTemporaryIdentity
                ? WQPatchFileIdentity(
                    device: UInt64(temporaryInfo.st_dev),
                    inode: UInt64(temporaryInfo.st_ino)
                )
                : nil
            var temporaryInstalled = false
            do {
                guard hasTemporaryIdentity else { throw WQPatchError.applyFailed }
                try writeAll(data, fd: fd)
                guard fchmod(fd, mode_t(mode)) == 0, fsync(fd) == 0 else {
                    throw WQPatchError.applyFailed
                }
                let latest = try readAt(parent: parent, leaf: leaf)
                try assertExpected(
                    latest,
                    digest: expectedCurrentDigest,
                    absent: expectedAbsent,
                    mode: expectedCurrentMode,
                    identity: expectedCurrentIdentity
                )
                let lastDigestMatches: Bool
                if let latest, let expectedCurrentDigest {
                    lastDigestMatches = WQPatchCodec.digest(latest.data) == expectedCurrentDigest
                } else {
                    lastDigestMatches = latest == nil && expectedCurrentDigest == nil
                }
                traceAtomicReplace(
                    "LAST IDENTITY CHECK path=\(path) leaf=\(leaf) " +
                        "expectedIdentity=\(expectedCurrentIdentity.map { "\($0.device):\($0.inode)" } ?? "unspecified") " +
                        "identity=\(latest.map { "\($0.identity.device):\($0.identity.inode)" } ?? "absent") " +
                        "bytes=\(latest?.data.count ?? 0) " +
                        "expectedDigest=\(expectedCurrentDigest?.base64EncodedString() ?? "none") " +
                        "digestMatches=\(lastDigestMatches) " +
                        "expectedMode=\(expectedCurrentMode.map { String($0) } ?? "unspecified") " +
                        "mode=\(latest.map { String($0.mode) } ?? "absent")"
                )
#if WQPATCH_TESTING
                traceAtomicReplace("FINAL REPLACE WINDOW HOOK: path=\(path) leaf=\(leaf)")
                try WQPatchTransaction.testBeforeFinalReplace?()
                traceAtomicReplace("FINAL REPLACE WINDOW HOOK RETURNED: path=\(path) leaf=\(leaf)")
#endif
                if expectedAbsent {
                    // Install only if the leaf is still absent; an externally
                    // created leaf is preserved and reported, never replaced.
                    let installError = renameExclusively(parent: parent, from: temporary, to: leaf)
                    if installError == EEXIST { throw WQPatchError.targetModified }
                    guard installError == 0 else { throw WQPatchError.applyFailed }
                    temporaryInstalled = true
                } else {
                    guard let latest else { throw WQPatchError.targetModified }
                    // Verify the quarantined inode against digest/mode and
                    // the exact identity just validated, even when the
                    // caller did not supply an identity.
                    let verifiedIdentity = expectedCurrentIdentity ?? latest.identity
                    let quarantine = ".wqpatch-replace-\(UUID().uuidString)"
                    traceAtomicReplace(
                        "QUARANTINE RENAME START: path=\(path) source=\(leaf) destination=\(quarantine)"
                    )
                    let quarantineError = renameExclusively(parent: parent, from: leaf, to: quarantine)
                    traceAtomicReplace(
                        "QUARANTINE RENAME RESULT: path=\(path) destination=\(quarantine) errno=\(quarantineError)"
                    )
                    if quarantineError == ENOENT { throw WQPatchError.targetModified }
                    guard quarantineError == 0 else { throw WQPatchError.applyFailed }
                    if syncDirectory(parent) != 0 {
                        guard restoreQuarantineEntry(
                            parent: parent,
                            quarantine: quarantine,
                            leaf: leaf,
                            identity: verifiedIdentity,
                            expectedDigest: WQPatchCodec.digest(latest.data),
                            expectedMode: latest.mode
                        ) else {
                            throw WQPatchError.recoveryRequired
                        }
                        throw WQPatchError.applyFailed
                    }
                    let quarantined: FileSnapshot
                    do {
                        guard let snapshot = try readAt(parent: parent, leaf: quarantine) else {
                            throw WQPatchError.targetModified
                        }
                        try assertExpected(
                            snapshot,
                            digest: expectedCurrentDigest,
                            absent: false,
                            mode: expectedCurrentMode,
                            identity: verifiedIdentity
                        )
                        quarantined = snapshot
                    } catch {
                        traceAtomicReplace(
                            "QUARANTINED ENTRY NO LONGER MATCHES LAST CHECK: " +
                                "path=\(path) quarantine=\(quarantine)"
                        )
                        if preserveQuarantinedEntryAtLeaf(
                            parent: parent,
                            quarantine: quarantine,
                            leaf: leaf,
                            expected: latest
                        ) {
                            throw WQPatchError.targetModified
                        }
                        // Restore only the original verified inode and bytes;
                        // otherwise preserve the quarantine for recovery.
                        guard restoreQuarantineEntry(
                            parent: parent,
                            quarantine: quarantine,
                            leaf: leaf,
                            identity: verifiedIdentity,
                            expectedDigest: WQPatchCodec.digest(latest.data),
                            expectedMode: latest.mode
                        ) else {
                            throw WQPatchError.recoveryRequired
                        }
                        throw WQPatchError.targetModified
                    }
                    traceAtomicReplace(
                        "TEMPORARY INSTALL START: path=\(path) source=\(temporary) destination=\(leaf)"
                    )
                    let installError = renameExclusively(parent: parent, from: temporary, to: leaf)
                    traceAtomicReplace(
                        "TEMPORARY INSTALL RESULT: path=\(path) destination=\(leaf) errno=\(installError)"
                    )
                    guard installError == 0 else {
                        if installError != EEXIST,
                           restoreQuarantineEntry(
                               parent: parent,
                               quarantine: quarantine,
                               leaf: leaf,
                               identity: quarantined.identity,
                               expectedDigest: WQPatchCodec.digest(quarantined.data),
                               expectedMode: quarantined.mode
                           ) {
                            throw WQPatchError.applyFailed
                        }
                        // An external leaf now exists, or restoring the
                        // verified original failed: the quarantine stays
                        // intact for recovery; only our temp is removed.
                        throw WQPatchError.recoveryRequired
                    }
                    temporaryInstalled = true
                    guard unlinkVerified(
                        parent: parent,
                        name: quarantine,
                        identity: quarantined.identity,
                        expectedDigest: WQPatchCodec.digest(quarantined.data),
                        expectedMode: quarantined.mode
                    ) else {
                        throw WQPatchError.recoveryRequired
                    }
                }
                guard syncDirectory(parent) == 0 else { throw WQPatchError.applyFailed }
            } catch {
                if !temporaryInstalled, let temporaryIdentity,
                   let partial = try? readAt(parent: parent, leaf: temporary),
                   partial.identity == temporaryIdentity {
                    _ = unlinkVerified(
                        parent: parent,
                        name: temporary,
                        identity: temporaryIdentity,
                        expectedDigest: WQPatchCodec.digest(partial.data),
                        expectedMode: partial.mode
                    )
                }
                throw error
            }
        }
    }

    static func removeFile(
        relativePath: String,
        root: URL,
        expectedDigest: Data,
        expectedMode: UInt16,
        expectedIdentity: WQPatchFileIdentity? = nil
    ) throws {
        let path = try WQPatchCodec.canonicalRelative(relativePath)
        try withParent(path, root: root, createParents: false) { parent, leaf in
            let current = try readAt(parent: parent, leaf: leaf)
            guard let current,
                  WQPatchCodec.digest(current.data) == expectedDigest,
                  current.mode == expectedMode,
                  expectedIdentity == nil || current.identity == expectedIdentity else {
                throw WQPatchError.targetModified
            }
            traceAtomicReplace(
                "REMOVE LAST IDENTITY CHECK path=\(path) leaf=\(leaf) " +
                    "expectedIdentity=\(expectedIdentity.map { "\($0.device):\($0.inode)" } ?? "unspecified") " +
                    "identity=\(current.identity.device):\(current.identity.inode) " +
                    "bytes=\(current.data.count) digestMatches=true mode=\(current.mode)"
            )
#if WQPATCH_TESTING
            traceAtomicReplace("FINAL REMOVE WINDOW HOOK: path=\(path) leaf=\(leaf)")
            try WQPatchTransaction.testBeforeFinalReplace?()
            traceAtomicReplace("FINAL REMOVE WINDOW HOOK RETURNED: path=\(path) leaf=\(leaf)")
#endif
            let quarantine = ".wqpatch-replace-\(UUID().uuidString)"
            traceAtomicReplace(
                "REMOVE QUARANTINE RENAME START: path=\(path) source=\(leaf) destination=\(quarantine)"
            )
            let quarantineError = renameExclusively(parent: parent, from: leaf, to: quarantine)
            traceAtomicReplace(
                "REMOVE QUARANTINE RENAME RESULT: path=\(path) destination=\(quarantine) errno=\(quarantineError)"
            )
            if quarantineError == ENOENT { throw WQPatchError.targetModified }
            guard quarantineError == 0 else { throw WQPatchError.applyFailed }
            if syncDirectory(parent) != 0 {
                if restoreQuarantineEntry(
                    parent: parent,
                    quarantine: quarantine,
                    leaf: leaf,
                    identity: current.identity,
                    expectedDigest: expectedDigest,
                    expectedMode: expectedMode
                ) {
                    throw WQPatchError.applyFailed
                }
                if preserveQuarantinedEntryAtLeaf(
                    parent: parent,
                    quarantine: quarantine,
                    leaf: leaf,
                    expected: current
                ) {
                    throw WQPatchError.targetModified
                }
                throw WQPatchError.recoveryRequired
            }
            let quarantined: FileSnapshot
            do {
                guard let snapshot = try readAt(parent: parent, leaf: quarantine),
                      WQPatchCodec.digest(snapshot.data) == expectedDigest,
                      snapshot.mode == expectedMode,
                      snapshot.identity == current.identity else {
                    throw WQPatchError.targetModified
                }
                quarantined = snapshot
            } catch {
                traceAtomicReplace(
                    "REMOVE QUARANTINED ENTRY NO LONGER MATCHES LAST CHECK: " +
                        "path=\(path) quarantine=\(quarantine)"
                )
                if preserveQuarantinedEntryAtLeaf(
                    parent: parent,
                    quarantine: quarantine,
                    leaf: leaf,
                    expected: current
                ) {
                    throw WQPatchError.targetModified
                }
                guard restoreQuarantineEntry(
                    parent: parent,
                    quarantine: quarantine,
                    leaf: leaf,
                    identity: current.identity,
                    expectedDigest: expectedDigest,
                    expectedMode: expectedMode
                ) else {
                    throw WQPatchError.recoveryRequired
                }
                throw WQPatchError.targetModified
            }
            traceAtomicReplace(
                "REMOVE VERIFIED QUARANTINE UNLINK START: path=\(path) quarantine=\(quarantine)"
            )
            guard unlinkVerified(
                parent: parent,
                name: quarantine,
                identity: quarantined.identity,
                expectedDigest: WQPatchCodec.digest(quarantined.data),
                expectedMode: quarantined.mode
            ) else {
                traceAtomicReplace(
                    "REMOVE VERIFIED QUARANTINE UNLINK FAILED: path=\(path) quarantine=\(quarantine)"
                )
                throw WQPatchError.recoveryRequired
            }
            traceAtomicReplace(
                "REMOVE VERIFIED QUARANTINE UNLINK PASS: path=\(path) quarantine=\(quarantine)"
            )
            guard syncDirectory(parent) == 0 else {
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
            guard result == 0, fsync(directoryFD) == 0 else {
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
            guard fsync(directoryFD) == 0 else {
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
        maximumBytes: Int? = nil,
        expectedDirectoryIdentity: WQPatchDirectoryIdentity? = nil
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
        if let expectedDirectoryIdentity {
            var directoryInfo = stat()
            guard fstat(directoryFD, &directoryInfo) == 0,
                  directoryInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR),
                  WQPatchDirectoryIdentity(
                      device: UInt64(directoryInfo.st_dev),
                      inode: UInt64(directoryInfo.st_ino)
                  ) == expectedDirectoryIdentity else {
                throw WQPatchError.recoveryRequired
            }
        }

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
              afterModificationNanosecondsMatch,
              after.st_ctimespec.tv_sec == opened.st_ctimespec.tv_sec,
              after.st_ctimespec.tv_nsec == opened.st_ctimespec.tv_nsec else {
            throw WQPatchError.recoveryRequired
        }
        return FileSnapshot(
            data: data,
            mode: UInt16(opened.st_mode & 0o7777),
            identity: WQPatchFileIdentity(device: UInt64(opened.st_dev), inode: UInt64(opened.st_ino)),
            stamp: FileStamp(opened)
        )
    }

    static func supportFileMatches(
        name: String,
        directory: URL,
        snapshot: FileSnapshot
    ) throws -> Bool {
        guard isSafeSupportName(name) else { throw WQPatchError.unsafePath }
        guard let expectedStamp = snapshot.stamp else { return false }
        let directoryFD = open(directory.path, directoryFlags)
        guard directoryFD >= 0 else { return false }
        defer { close(directoryFD) }

        func matches(_ info: stat) -> Bool {
            info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG)
                && WQPatchFileIdentity(device: UInt64(info.st_dev), inode: UInt64(info.st_ino))
                    == snapshot.identity
                && FileStamp(info) == expectedStamp
        }

        var namedBefore = stat()
        guard name.withCString({
            fstatat(directoryFD, $0, &namedBefore, AT_SYMLINK_NOFOLLOW)
        }) == 0,
              matches(namedBefore) else {
            return false
        }

        let fd = name.withCString { openat(directoryFD, $0, readFlags) }
        guard fd >= 0 else { return false }
        defer { close(fd) }

        var opened = stat()
        guard fstat(fd, &opened) == 0, matches(opened) else { return false }

        var after = stat()
        guard fstat(fd, &after) == 0, matches(after) else { return false }

        var namedAfter = stat()
        guard name.withCString({
            fstatat(directoryFD, $0, &namedAfter, AT_SYMLINK_NOFOLLOW)
        }) == 0,
              matches(namedAfter) else {
            return false
        }
        return true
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
        return FileSnapshot(
            data: data,
            mode: UInt16(opened.st_mode & 0o7777),
            identity: WQPatchFileIdentity(device: UInt64(opened.st_dev), inode: UInt64(opened.st_ino))
        )
    }

    private static func assertExpected(
        _ current: FileSnapshot?,
        digest: Data?,
        absent: Bool,
        mode: UInt16?,
        identity: WQPatchFileIdentity?
    ) throws {
        if absent {
            guard current == nil else { throw WQPatchError.targetModified }
        } else {
            guard let current,
                  let digest,
                  WQPatchCodec.digest(current.data) == digest,
                  mode == nil || current.mode == mode,
                  identity == nil || current.identity == identity else {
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
            guard !isPrivate || !password.isEmpty else { throw WQPatchError.passwordRequired }
            let bundles = try bundleIDs.map(WQPatchCodec.canonicalBundle)
            guard !bundles.isEmpty,
                  Set(bundles).count == bundles.count,
                  bundles.allSatisfy({ !$0.hasPrefix("systemgroup.") }) else {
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
            sourceIsAppGroup: bundleID.hasPrefix("group."),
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
            sourceIsAppGroup: bundleID.hasPrefix("group."),
            selectedPaths: selectedPaths,
            name: name,
            author: author,
            isPrivate: isPrivate,
            password: password,
            error: error
        )
    }

    @objc(createPatchWithContainer:bundleID:additionalBundleIDs:sourceIsAppGroup:selectedPaths:name:author:isPrivate:password:error:)
    public static func createPatch(
        container: String,
        bundleID: String,
        additionalBundleIDs: [String],
        sourceIsAppGroup: Bool,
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
            sourceIsAppGroup: sourceIsAppGroup,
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
        sourceIsAppGroup: Bool,
        selectedPaths: [String],
        name: String,
        author: String,
        isPrivate: Bool,
        password: String,
        error: NSErrorPointer
    ) -> String? {
        do {
            let project = try makeProjectFromSources(
                container: container,
                bundleIdentifiers: bundleIdentifiers,
                sourceIsAppGroup: sourceIsAppGroup,
                selectedPaths: selectedPaths,
                name: name,
                author: author,
                isPrivate: isPrivate,
                password: password
            )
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

    static func makeProjectFromSources(
        container: String,
        bundleIdentifiers: [String],
        sourceIsAppGroup: Bool,
        selectedPaths: [String],
        name: String,
        author: String,
        isPrivate: Bool,
        password: String
    ) throws -> WQPatchProject {
        guard !isPrivate || !password.isEmpty else { throw WQPatchError.passwordRequired }
        let bundles = try bundleIdentifiers.map(WQPatchCodec.canonicalBundle)
        guard !bundles.isEmpty,
              Set(bundles).count == bundles.count,
              bundles.allSatisfy({ !$0.hasPrefix("systemgroup.") }),
              let bundle = bundles.first else {
            throw WQPatchError.invalidBundle
        }
        guard sourceIsAppGroup == bundle.hasPrefix("group.") else {
            throw WQPatchError.invalidBundle
        }
        let root = try SecurePatchFileSystem.canonicalRoot(
            URL(fileURLWithPath: container, isDirectory: true),
            forBundleIdentifier: bundle,
            isAppGroup: sourceIsAppGroup
        )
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
                directories.append(WQPatchDirectory(
                    id: UUID(),
                    bundleID: bundle,
                    relativePath: try WQPatchCodec.canonicalRelative(relative)
                ))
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
                    let values = try item.resourceValues(
                        forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]
                    )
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
                        directories.append(WQPatchDirectory(
                            id: UUID(),
                            bundleID: bundle,
                            relativePath: itemRelative
                        ))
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
        return project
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

    @objc(applyPatchWithPath:container:bundleID:password:previewToken:error:)
    public static func applyPatch(
        path: String,
        container: String,
        bundleID: String,
        password: String,
        previewToken: String,
        error: NSErrorPointer
    ) -> Bool {
        do {
            let project = try currentProject(at: URL(fileURLWithPath: path), password: password)
            let bundle = try WQPatchCodec.canonicalBundle(bundleID)
            guard project.allBundleIdentifiers.count == 1 else {
                throw WQPatchError.multipleBundlesUnsupported
            }
            guard project.allBundleIdentifiers.first == bundle else {
                throw WQPatchError.invalidBundle
            }
            let containerRoot = URL(fileURLWithPath: container, isDirectory: true)
            try adoptOriginal3105Transaction(project: project, roots: [bundle: containerRoot])
            let backupRoot = try patchBackupRoot()
            _ = try WQPatchTransaction.apply(
                project: project,
                containerRoot: containerRoot,
                backupRoot: backupRoot,
                expectedPreviewToken: previewToken
            )
            return true
        } catch let caughtError {
            let code: Int
            if let patchError = caughtError as? WQPatchError, case .stalePreview = patchError {
                code = 15
            } else {
                code = 2
            }
            error?.pointee = NSError(domain: "WQPatch", code: code, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    @objc(applyPatchWithPath:containers:password:previewToken:error:)
    public static func applyPatch(
        path: String,
        containers: [String: String],
        password: String,
        previewToken: String,
        error: NSErrorPointer
    ) -> Bool {
        do {
            let project = try currentProject(at: URL(fileURLWithPath: path), password: password)
            let roots = containers.mapValues { URL(fileURLWithPath: $0, isDirectory: true) }
            try adoptOriginal3105Transaction(project: project, roots: roots)
            _ = try WQPatchTransaction.apply(
                project: project,
                containerRoots: roots,
                backupRoot: patchBackupRoot(),
                expectedPreviewToken: previewToken
            )
            return true
        } catch let caughtError {
            let code: Int
            if let patchError = caughtError as? WQPatchError, case .stalePreview = patchError {
                code = 15
            } else {
                code = 2
            }
            error?.pointee = NSError(domain: "WQPatch", code: code, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    @objc(previewPatchWithPath:containers:password:error:)
    public static func previewPatch(
        path: String,
        containers: [String: String],
        password: String,
        error: NSErrorPointer
    ) -> [[String: Any]]? {
        do {
            let project = try currentProject(at: URL(fileURLWithPath: path), password: password)
            let roots = containers.mapValues { URL(fileURLWithPath: $0, isDirectory: true) }
            // Preview/inspection must not mutate journals or backups, so
            // legacy adoption deliberately does not run here; it runs on
            // the execution path after user confirmation. If an unadopted
            // legacy transaction exists, this preview may not see it, and
            // execution adoption plus receipt revalidation will surface any
            // state difference as stalePreview instead of acting blindly.
            return try WQPatchTransaction.previewApply(
                project: project,
                containerRoots: roots,
                backupRoot: patchBackupRoot()
            )
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 10, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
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
            let project = try currentProject(at: URL(fileURLWithPath: path), password: password)
            guard project.allBundleIdentifiers.count == 1,
                  let bundleID = project.allBundleIdentifiers.first else {
                throw WQPatchError.multipleBundlesUnsupported
            }
            try restorePatch(
                project: project,
                containers: [bundleID: container],
                allowChangedTargets: false,
                previewToken: nil
            )
            return true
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
        restorePatch(
            path: path,
            containers: containers,
            password: password,
            allowChangedTargets: false,
            error: error
        )
    }

    @objc(restorePatchWithPath:containers:password:allowChangedTargets:error:)
    public static func restorePatch(
        path: String,
        containers: [String: String],
        password: String,
        allowChangedTargets: Bool,
        error: NSErrorPointer
    ) -> Bool {
        restorePatch(
            path: path,
            containers: containers,
            password: password,
            previewToken: nil,
            allowChangedTargets: allowChangedTargets,
            error: error
        )
    }

    @objc(restorePatchWithPath:containers:password:previewToken:allowChangedTargets:error:)
    public static func restorePatch(
        path: String,
        containers: [String: String],
        password: String,
        previewToken: String?,
        allowChangedTargets: Bool,
        error: NSErrorPointer
    ) -> Bool {
        do {
            let project = try currentProject(at: URL(fileURLWithPath: path), password: password)
            try restorePatch(
                project: project,
                containers: containers,
                allowChangedTargets: allowChangedTargets,
                previewToken: previewToken
            )
            return true
        } catch let caughtError {
            let code: Int
            if let patchError = caughtError as? WQPatchError, case .stalePreview = patchError {
                code = 15
            } else {
                code = 3
            }
            error?.pointee = NSError(domain: "WQPatch", code: code, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    private static func restorePatch(
        project: WQPatchProject,
        containers: [String: String],
        allowChangedTargets: Bool,
        previewToken: String?
    ) throws {
        let targetRoots = containers.mapValues { URL(fileURLWithPath: $0, isDirectory: true) }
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
        try WQPatchTransaction.restore(
            projectID: project.id,
            containerRoots: targetRoots,
            backupRoot: backupRoot,
            allowChangedTargets: allowChangedTargets,
            previewToken: previewToken
        )
    }

    @objc(adoptLegacy3105WithPath:containers:password:previewToken:error:)
    public static func adoptLegacy3105(
        path: String,
        containers: [String: String],
        password: String,
        previewToken: String,
        error: NSErrorPointer
    ) -> Bool {
        do {
            guard !previewToken.isEmpty else { throw WQPatchError.stalePreview }
            let project = try currentProject(at: URL(fileURLWithPath: path), password: password)
            let roots = containers.mapValues { URL(fileURLWithPath: $0, isDirectory: true) }
            guard try WQPatchTransaction.adoptLegacy3105Transaction(
                project: project,
                containerRoots: roots,
                legacyBackupRoot: original3105BackupRoot(),
                backupRoot: patchBackupRoot(),
                otherBackupRoots: [legacyPatchBackupRoot()],
                expectedLegacyPreviewToken: previewToken
            ) else {
                throw WQPatchError.stalePreview
            }
            return true
        } catch let caughtError {
            let code: Int
            if let patchError = caughtError as? WQPatchError {
                switch patchError {
                case .stalePreview, .legacyMigrationUnsafe, .targetModified:
                    code = 15
                default:
                    code = 11
                }
            } else {
                code = 11
            }
            error?.pointee = NSError(domain: "WQPatch", code: code, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return false
        }
    }

    @objc(prepareRestorePreviewWithPath:containers:password:allowChangedTargets:error:)
    public static func prepareRestorePreview(
        path: String,
        containers: [String: String],
        password: String,
        allowChangedTargets: Bool,
        error: NSErrorPointer
    ) -> NSDictionary? {
        do {
            let project = try currentProject(at: URL(fileURLWithPath: path), password: password)
            let roots = containers.mapValues { URL(fileURLWithPath: $0, isDirectory: true) }
            return try WQPatchTransaction.restorePreview(
                project: project,
                containerRoots: roots,
                backupRoots: [try patchBackupRoot(), try legacyPatchBackupRoot()],
                legacyBackupRoots: [try original3105BackupRoot()],
                allowChangedTargets: allowChangedTargets
            ) as NSDictionary
        } catch let caughtError {
            let code: Int
            if let patchError = caughtError as? WQPatchError, case .stalePreview = patchError {
                code = 15
            } else {
                code = 11
            }
            error?.pointee = NSError(domain: "WQPatch", code: code, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    @objc(restorePreviewWithPath:containers:password:error:)
    public static func restorePreview(
        path: String,
        containers: [String: String],
        password: String,
        error: NSErrorPointer
    ) -> NSDictionary? {
        restorePreview(
            path: path,
            containers: containers,
            password: password,
            allowChangedTargets: false,
            error: error
        )
    }

    @objc(restorePreviewWithPath:containers:password:allowChangedTargets:error:)
    public static func restorePreview(
        path: String,
        containers: [String: String],
        password: String,
        allowChangedTargets: Bool,
        error: NSErrorPointer
    ) -> NSDictionary? {
        do {
            let project = try currentProject(at: URL(fileURLWithPath: path), password: password)
            let roots = containers.mapValues { URL(fileURLWithPath: $0, isDirectory: true) }
            return try WQPatchTransaction.restorePreview(
                project: project,
                containerRoots: roots,
                backupRoots: [try patchBackupRoot(), try legacyPatchBackupRoot()],
                legacyBackupRoots: [try original3105BackupRoot()],
                allowChangedTargets: allowChangedTargets
            ) as NSDictionary
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 11, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    @objc(bundleIdentifiersForPatchWithPath:password:error:)
    public static func bundleIdentifiers(
        path: String,
        password: String,
        error: NSErrorPointer
    ) -> [String]? {
        do {
            let project = try currentProject(at: URL(fileURLWithPath: path), password: password)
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
        try currentProject(
            at: URL(fileURLWithPath: path),
            password: password,
            requireWorkspaceForProtectedPackage: true
        )
    }

    private static func patchBackupRoot() throws -> URL {
        guard let supportDirectory = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first else {
            throw WQPatchError.cannotCreate
        }
        return supportDirectory
        .appendingPathComponent("WQFiles", isDirectory: true)
        .appendingPathComponent("PatchBackups", isDirectory: true)
    }

    private static func legacyPatchBackupRoot() throws -> URL {
        guard let documentsDirectory = FileManager.default.urls(
            for: .documentDirectory,
            in: .userDomainMask
        ).first else {
            throw WQPatchError.cannotCreate
        }
        return documentsDirectory.appendingPathComponent("PatchBackups", isDirectory: true)
    }

    private static func original3105PatchRoot() throws -> URL {
        guard let supportDirectory = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first else {
            throw WQPatchError.cannotCreate
        }
        return supportDirectory.appendingPathComponent("PatchProjects", isDirectory: true)
    }

    private static func original3105BackupRoot() throws -> URL {
        try original3105PatchRoot().appendingPathComponent("Backups", isDirectory: true)
    }

    private static func adoptOriginal3105Transaction(
        project: WQPatchProject,
        roots: [String: URL]
    ) throws {
        _ = try WQPatchTransaction.adoptLegacy3105Transaction(
            project: project,
            containerRoots: roots,
            legacyBackupRoot: original3105BackupRoot(),
            backupRoot: patchBackupRoot(),
            otherBackupRoots: [try legacyPatchBackupRoot()]
        )
    }

    @objc(migrateLegacyPackagesWithError:)
    public static func migrateLegacyPackages(error: NSErrorPointer) -> [String]? {
        do {
            let documents = try FileManager.default.url(
                for: .documentDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: true
            )
            let migrated = try WQPatchPackageStore.migrateLegacyPackages(
                from: original3105PatchRoot(),
                to: documents.appendingPathComponent("Patches", isDirectory: true)
            )
            return migrated.map(\.path)
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 14, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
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

    @objc(inspectPatchWithPath:error:)
    public static func inspectPatch(path: String, error: NSErrorPointer) -> [String: Any]? {
        do {
            let packageURL = URL(fileURLWithPath: path)
            let data = try readRegularPackage(at: packageURL)
            let summary = try WQPatchCodec.inspect(data)
            var result: [String: Any] = [
                "packageID": summary.packageID.uuidString,
                "schemaVersion": summary.schemaVersion,
                "isPasswordProtected": summary.isPasswordProtected,
                "format": path.lowercased().hasSuffix(".3105pass") ? ".3105pass" : ".3105"
            ]
            if !summary.isPasswordProtected {
                let project = try WQPatchCodec.decode(data)
                result["name"] = project.name
                result["author"] = project.author
                result["isPrivate"] = project.isPrivate
                result["bundleIdentifiers"] = project.allBundleIdentifiers
                result["ruleCount"] = project.rules.count
                result["directoryCount"] = project.directories.count
                result["replacementBytes"] = project.rules.reduce(Int64(0)) {
                    $0 + Int64($1.replacementData.count)
                }
                result["packageSize"] = Int64(data.count)
            }
            return result
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 9, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    @objc(inspectPatchWithPath:password:error:)
    public static func inspectPatch(
        path: String,
        password: String,
        error: NSErrorPointer
    ) -> [String: Any]? {
        do {
            let packageURL = URL(fileURLWithPath: path)
            let data = try readRegularPackage(at: packageURL)
            let summary = try WQPatchCodec.inspect(data)
            let project = try WQPatchCodec.decode(
                data,
                password: summary.isPasswordProtected ? password : nil
            )
            let ruleBytes = project.rules.reduce(Int64(0)) {
                $0 + Int64($1.replacementData.count)
            }
            let packageSize = Int64(data.count)
            return [
                "packageID": summary.packageID.uuidString,
                "name": project.name,
                "author": project.author,
                "isPrivate": project.isPrivate,
                "isPasswordProtected": summary.isPasswordProtected,
                "schemaVersion": summary.schemaVersion,
                "format": path.lowercased().hasSuffix(".3105pass") ? ".3105pass" : ".3105",
                "bundleIdentifiers": project.allBundleIdentifiers,
                "ruleCount": project.rules.count,
                "directoryCount": project.directories.count,
                "replacementBytes": ruleBytes,
                "packageSize": packageSize
            ] as [String: Any]
        } catch let caughtError {
            error?.pointee = NSError(domain: "WQPatch", code: 9, userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
            ])
            return nil
        }
    }

    @objc(installationStatusWithPath:container:password:error:)
    public static func installationStatus(
        path: String,
        container: String,
        password: String,
        error: NSErrorPointer
    ) -> NSDictionary? {
        do {
            let project = try currentProject(at: URL(fileURLWithPath: path), password: password)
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
            let project = try currentProject(at: packageURL, password: password)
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
            let isAuthenticationFailure: Bool
            if let patchError = caughtError as? WQPatchError,
               case .invalidPassword = patchError {
                isAuthenticationFailure = true
            } else {
                isAuthenticationFailure = false
            }
            error?.pointee = NSError(
                domain: isAuthenticationFailure ? "WQPatchImportAuthentication" : "WQPatch",
                code: isAuthenticationFailure ? 1 : 4,
                userInfo: [
                NSLocalizedDescriptionKey: caughtError.localizedDescription
                ]
            )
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

    private static func currentProject(
        at url: URL,
        password: String,
        requireWorkspaceForProtectedPackage: Bool = false
    ) throws -> WQPatchProject {
        let data = try readRegularPackage(at: url)
        let summary = try WQPatchCodec.inspect(data)
        let workspace = try WQPatchWorkspaceStore.workspaceURL(
            projectID: summary.packageID,
            in: url.deletingLastPathComponent()
        )
        if requireWorkspaceForProtectedPackage,
           summary.isPasswordProtected,
           workspace == nil {
            throw WQPatchError.privateWorkspaceUnavailable
        }
        let project = try WQPatchCodec.decode(
            data,
            password: summary.isPasswordProtected ? password : nil
        )
        guard let workspace else { return project }
        return try WQPatchWorkspaceStore.snapshot(baseProject: project, workspaceURL: workspace)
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
