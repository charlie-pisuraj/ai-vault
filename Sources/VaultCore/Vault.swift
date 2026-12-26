import CryptoKit
import Foundation

/// The encrypted store. Listing and adding need no unlock; every read of a value, and every change
/// to an existing secret, needs an `UnlockSession`.
public final class Vault {
    public let dir: URL
    public let device: DeviceKey
    public let states: StateStore
    public let audit: AuditLog
    private let recoveryPublic: P256.KeyAgreement.PublicKey

    struct Identity: Codable {
        var device: Data
        var recoveryPublic: Data
    }

    /// `AIVAULT_HOME` selects a separate vault with its own keys, for testing.
    public static var defaultDir: URL {
        if let p = ProcessInfo.processInfo.environment["AIVAULT_HOME"], !p.isEmpty {
            return URL(fileURLWithPath: (p as NSString).expandingTildeInPath).standardizedFileURL
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/AIVault")
    }

    /// Names this vault's keychain items. Foundation shortens /private/tmp to /tmp only once the folder
    /// exists, so use one spelling here or the key saved at creation is not found again.
    public static func scope(for dir: URL) -> String {
        var path = dir.path
        if ["/tmp/", "/var/", "/etc/"].contains(where: path.hasPrefix) { path = "/private" + path }
        return SHA256.hash(data: Data(path.utf8)).prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    private init(dir: URL, device: DeviceKey, recovery: P256.KeyAgreement.PublicKey, states: StateStore) {
        self.dir = dir
        self.device = device
        self.states = states
        recoveryPublic = recovery
        audit = AuditLog(url: dir.appendingPathComponent("audit.jsonl"))
    }

    // MARK: Create, open, recover

    public static func exists(states: StateStore) throws -> Bool { try states.read("identity") != nil }
    public static func hasFiles(dir: URL) -> Bool {
        FileManager.default.fileExists(atPath: dir.appendingPathComponent("recovery.age").path)
    }

    public static func create(dir: URL, states: StateStore, device: DeviceKey, recoveryPassphrase: String,
                              logN: Int = 18) throws -> Vault {
        guard try !exists(states: states), !hasFiles(dir: dir) else { throw VaultError("A vault already exists here.") }
        let fm = FileManager.default
        try fm.createDirectory(at: dir.appendingPathComponent("secrets"), withIntermediateDirectories: true)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        let recovery = P256.KeyAgreement.PrivateKey()
        try writeFile(Age.encrypt(recovery.rawRepresentation, passphrase: recoveryPassphrase, logN: logN),
                      to: dir.appendingPathComponent("recovery.age"))
        try states.write("identity", JSON.canonical.encode(
            Identity(device: device.blob, recoveryPublic: recovery.publicKey.x963Representation)))
        return Vault(dir: dir, device: device, recovery: recovery.publicKey, states: states)
    }

    public static func open(dir: URL, states: StateStore, openDevice: (Data) throws -> DeviceKey) throws -> Vault {
        guard let data = try states.read("identity") else {
            throw VaultError(hasFiles(dir: dir)
                ? "This Mac has no key for this vault. Open the AI Vault app to recover it with your passphrase."
                : "No vault yet. Open the AI Vault app to create one.")
        }
        let id = try JSONDecoder().decode(Identity.self, from: data)
        return try Vault(dir: dir, device: openDevice(id.device),
                         recovery: .init(x963Representation: id.recoveryPublic), states: states)
    }

    /// Moves a vault folder to a new device key using the recovery passphrase.
    public static func recover(dir: URL, states: StateStore, device: DeviceKey, passphrase: String) throws -> Vault {
        let raw = try Age.decrypt(Data(contentsOf: dir.appendingPathComponent("recovery.age")), passphrase: passphrase)
        let recovery = try P256.KeyAgreement.PrivateKey(rawRepresentation: raw)
        let vault = Vault(dir: dir, device: device, recovery: recovery.publicKey, states: states)
        var updated: [SecretRecord] = []
        for var r in try vault.records() {
            let info = Data(r.meta.name.utf8)
            let dek = try unwrapKey(r.recoveryWrap, with: recovery, info: info)
            _ = try open(r, dek)
            r.deviceWrap = try wrapKey(dek, to: device.publicKey, info: info)
            updated.append(r)
        }
        for r in updated { try vault.save(r) }
        try states.write("identity", JSON.canonical.encode(
            Identity(device: device.blob, recoveryPublic: recovery.publicKey.x963Representation)))
        try states.delete("remote")
        return vault
    }

    // MARK: Records

    private func file(_ name: String) -> URL {
        let h = SHA256.hash(data: Data(name.utf8)).map { String(format: "%02x", $0) }.joined()
        return dir.appendingPathComponent("secrets/\(h).json")
    }

    static func writeFile(_ data: Data, to url: URL) throws {
        let tmp = url.appendingPathExtension("tmp-\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: tmp.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw VaultError("Cannot write \(url.path).")
        }
        guard rename(tmp.path, url.path) == 0 else {
            unlink(tmp.path)
            throw VaultError("Cannot write \(url.path).")
        }
    }

    private func save(_ r: SecretRecord) throws { try Self.writeFile(JSON.pretty.encode(r), to: file(r.meta.name)) }

    func records() throws -> [SecretRecord] {
        try FileManager.default.contentsOfDirectory(at: dir.appendingPathComponent("secrets"), includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "json" }
            .compactMap { url in
                guard let r = try? JSONDecoder().decode(SecretRecord.self, from: Data(contentsOf: url)),
                      file(r.meta.name).lastPathComponent == url.lastPathComponent else { return nil }
                return r
            }
            .sorted { $0.meta.name < $1.meta.name }
    }

    public func list() throws -> [SecretMeta] { try records().map(\.meta) }

    public func record(_ name: String) throws -> SecretRecord {
        guard let d = try? Data(contentsOf: file(name)), let r = try? JSONDecoder().decode(SecretRecord.self, from: d),
              r.meta.name == name else { throw VaultError("No secret named '\(name)'.") }
        return r
    }

    public func has(_ name: String) -> Bool { FileManager.default.fileExists(atPath: file(name).path) }

    /// Ranks by how many query words appear, weighting names and tags over descriptions.
    public func search(_ query: String) throws -> [SecretMeta] {
        let words = query.lowercased().split { !$0.isLetter && !$0.isNumber }.map(String.init)
        guard !words.isEmpty else { return try list() }
        return try list().map { m -> (SecretMeta, Int) in
            let strong = ([m.name, m.envVar ?? ""] + m.tags).joined(separator: " ").lowercased()
            let weak = m.description.lowercased()
            return (m, words.reduce(0) { $0 + (strong.contains($1) ? 3 : 0) + (weak.contains($1) ? 2 : 0) })
        }
        .filter { $0.1 > 0 }.sorted { $0.1 > $1.1 }.map(\.0)
    }

    // MARK: Values

    private func seal(_ meta: SecretMeta, _ value: Data) throws -> SecretRecord {
        try meta.validate()
        let dek = SymmetricKey(size: .bits256), info = Data(meta.name.utf8)
        let box = try AES.GCM.seal(value, using: dek, authenticating: meta.authenticatedBytes)
        return try SecretRecord(meta: meta, sealed: box.combined!,
                                deviceWrap: wrapKey(dek, to: device.publicKey, info: info),
                                recoveryWrap: wrapKey(dek, to: recoveryPublic, info: info))
    }

    static func open(_ r: SecretRecord, _ dek: SymmetricKey) throws -> Data {
        do {
            return try AES.GCM.open(.init(combined: r.sealed), using: dek, authenticating: r.meta.authenticatedBytes)
        } catch {
            throw VaultError("'\(r.meta.name)' failed its integrity check. Its file was changed outside the vault.")
        }
    }

    /// Adding needs no unlock because it only uses public keys. Replacing goes through `update`.
    public func add(_ meta: SecretMeta, value: Data) throws {
        guard !has(meta.name) else { throw VaultError("'\(meta.name)' already exists.") }
        guard !value.isEmpty else { throw VaultError("The value is empty.") }
        try save(seal(meta, value))
        audit.write(.init(action: "add", secrets: [meta.name], outcome: "ok"))
    }

    func dataKey(_ r: SecretRecord, _ s: UnlockSession) throws -> SymmetricKey {
        try s.unwrap(r.deviceWrap, info: Data(r.meta.name.utf8))
    }

    public func value(_ r: SecretRecord, _ s: UnlockSession) throws -> Data { try Self.open(r, dataKey(r, s)) }

    /// Re-encrypts under a fresh key, so keys released earlier (for example while remote approval is
    /// armed) stop working.
    public func update(_ name: String, _ s: UnlockSession, value: Data? = nil,
                       change: (inout SecretMeta) -> Void) throws {
        let old = try record(name)
        let current = try self.value(old, s)
        var meta = old.meta
        change(&meta)
        meta.name = old.meta.name
        meta.updatedAt = Int(Date().timeIntervalSince1970)
        try save(seal(meta, value ?? current))
        audit.write(.init(action: "edit", secrets: [name], outcome: "ok"))
    }

    public func remove(_ name: String) throws {
        guard has(name) else { throw VaultError("No secret named '\(name)'.") }
        try FileManager.default.removeItem(at: file(name))
        audit.write(.init(action: "delete", secrets: [name], outcome: "ok"))
    }

    // MARK: Bundles

    struct Bundle: Codable {
        struct Item: Codable {
            var name, description: String
            var tags: [String]
            var envVar: String?
            var delivery: Delivery
            var value: Data
        }
        var format = "aivault-bundle-1"
        var items: [Item]
    }

    public func exportBundle(_ names: [String], passphrase: String, _ s: UnlockSession, logN: Int = 18) throws -> Data {
        let items = try names.map { n -> Bundle.Item in
            let r = try record(n), m = r.meta
            return try .init(name: m.name, description: m.description, tags: m.tags, envVar: m.envVar,
                             delivery: m.delivery, value: value(r, s))
        }
        guard !items.isEmpty else { throw VaultError("Nothing selected to export.") }
        let out = try Age.encrypt(JSON.canonical.encode(Bundle(items: items)), passphrase: passphrase, logN: logN)
        audit.write(.init(action: "export", secrets: names, outcome: "ok"))
        return out
    }

    public struct IncomingBundle {
        let bundle: Bundle
        public var names: [String] { bundle.items.map(\.name) }
    }

    public static func readBundle(_ data: Data, passphrase: String) throws -> IncomingBundle {
        let plain = try Age.decrypt(data, passphrase: passphrase.trimmingCharacters(in: .whitespacesAndNewlines))
        guard let b = try? JSONDecoder().decode(Bundle.self, from: plain), b.format == "aivault-bundle-1" else {
            throw VaultError("This file is not an AI Vault bundle.")
        }
        return IncomingBundle(bundle: b)
    }

    /// Imported secrets start with no allowed commands and no remote use: the sender's policy is not
    /// the recipient's. Existing names are never overwritten.
    public func importBundle(_ b: IncomingBundle) throws -> (added: [String], skipped: [String]) {
        var added: [String] = [], skipped: [String] = []
        for i in b.bundle.items {
            if has(i.name) { skipped.append(i.name); continue }
            try add(SecretMeta(name: i.name, description: i.description, tags: i.tags, envVar: i.envVar,
                               delivery: i.delivery), value: i.value)
            added.append(i.name)
        }
        return (added, skipped)
    }

    /// Serialises changes to private state between the app, the CLI and MCP servers.
    func locked<T>(_ body: () throws -> T) throws -> T {
        let fd = Darwin.open(dir.appendingPathComponent(".lock").path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw VaultError("Cannot lock the vault.") }
        defer { close(fd) }
        while flock(fd, LOCK_EX) != 0 {
            guard errno == EINTR else { throw VaultError("Cannot lock the vault.") }
        }
        return try body()
    }
}

public struct AuditEntry: Codable, Identifiable, Equatable {
    public var time = Int(Date().timeIntervalSince1970)
    public var action: String
    public var secrets: [String]
    public var command: String?
    public var cwd: String?
    public var client: String?
    public var approval: String?
    public var outcome: String
    public var id: String { "\(time)\(action)\(secrets)\(command ?? "")\(outcome)" }

    public init(action: String, secrets: [String], command: String? = nil, cwd: String? = nil,
                client: String? = nil, approval: String? = nil, outcome: String) {
        self.action = action
        self.secrets = secrets
        self.command = command
        self.cwd = cwd
        self.client = client
        self.approval = approval
        self.outcome = outcome
    }
}

/// One JSON object per line. Never contains values.
public struct AuditLog {
    let url: URL

    public func write(_ e: AuditEntry) {
        guard var d = try? JSON.canonical.encode(e) else { return }
        d.append(10)
        let fd = Darwin.open(url.path, O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        _ = d.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
        close(fd)
    }

    public func recent(_ limit: Int = 200) -> [AuditEntry] {
        guard let d = try? Data(contentsOf: url) else { return [] }
        return d.split(separator: 10).suffix(limit).reversed()
            .compactMap { try? JSONDecoder().decode(AuditEntry.self, from: $0) }
    }
}
