import CryptoKit
import Foundation

public struct VaultError: Error, LocalizedError, Equatable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

public enum Delivery: String, Codable, CaseIterable, Sendable {
    case env, stdin, file
}

/// One permitted command shape. `*` inside an argument is a wildcard within that argument;
/// a final `**` matches any remaining arguments.
public struct AllowRule: Codable, Equatable, Hashable, Sendable {
    public var argv: [String]
    public var cwd: String?
    public init(argv: [String], cwd: String? = nil) {
        self.argv = argv
        self.cwd = cwd
    }
}

/// Everything about a secret except its value. Readable without unlocking, but bound to the
/// ciphertext as authenticated data, so editing it on disk makes the secret undecryptable.
public struct SecretMeta: Codable, Equatable, Hashable, Identifiable, Sendable {
    public var name: String
    public var description: String
    public var tags: [String]
    public var envVar: String?
    public var delivery: Delivery
    public var allow: [AllowRule]
    public var remoteEnabled: Bool
    public var createdAt: Int
    public var updatedAt: Int
    public var id: String { name }

    public init(name: String, description: String = "", tags: [String] = [], envVar: String? = nil,
                delivery: Delivery = .env, allow: [AllowRule] = [], remoteEnabled: Bool = false) {
        self.name = name
        self.description = description
        self.tags = tags
        self.envVar = envVar
        self.delivery = delivery
        self.allow = allow
        self.remoteEnabled = remoteEnabled
        createdAt = Int(Date().timeIntervalSince1970)
        updatedAt = createdAt
    }

    public func validate() throws {
        guard name.range(of: #"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$"#, options: .regularExpression) != nil else {
            throw VaultError("Secret names use letters, digits, '.', '_', '/', '-' (max 128 characters).")
        }
        if let envVar { try Self.validateEnvVar(envVar) }
        for rule in allow where rule.argv.first?.isEmpty != false {
            throw VaultError("An allow rule needs a command.")
        }
    }

    public static func validateEnvVar(_ v: String) throws {
        guard v.range(of: #"^[A-Za-z_][A-Za-z0-9_]*$"#, options: .regularExpression) != nil else {
            throw VaultError("'\(v)' is not a valid environment variable name.")
        }
    }

    var authenticatedBytes: Data { get throws { try JSON.canonical.encode(self) } }
}

public struct WrappedKey: Codable, Equatable, Sendable {
    var enc: Data
    var ct: Data
}

public struct SecretRecord: Codable, Equatable, Sendable {
    public var meta: SecretMeta
    var sealed: Data
    var deviceWrap: WrappedKey
    var recoveryWrap: WrappedKey
}

enum JSON {
    static var canonical: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return e
    }
    static var pretty: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes, .prettyPrinted]
        return e
    }
}

extension SymmetricKey {
    var bytes: Data { withUnsafeBytes { Data($0) } }
}

public func randomBytes(_ n: Int) -> Data {
    SymmetricKey(size: SymmetricKeySize(bitCount: n * 8)).bytes
}
