import CryptoKit
import Foundation

/// Approval by authenticator code, for when Touch ID is out of reach.
///
/// Arming (with Touch ID) copies the keys of remote-enabled secrets into this app's keychain item
/// until the expiry time. While disarmed, nothing on disk or in the keychain can open a secret
/// without the Secure Enclave.
public final class RemoteApproval {
    struct State: Codable {
        struct Armed: Codable {
            var until: Date
            var keys: [String: Data]
        }
        var seed: Data
        var lastStep = 0
        var failures = 0
        var armed: Armed?
    }

    public static let maxFailures = 5
    private let vault: Vault
    private let now: () -> Date

    public init(_ vault: Vault, now: @escaping () -> Date = Date.init) {
        self.vault = vault
        self.now = now
    }

    private func load() throws -> State? {
        try vault.states.read("remote").map { try JSONDecoder().decode(State.self, from: $0) }
    }
    private func save(_ s: State) throws { try vault.states.write("remote", JSON.canonical.encode(s)) }

    public var isEnrolled: Bool { ((try? load()) ?? nil) != nil }

    /// Expiry time if armed. Clears expired keys as a side effect.
    public func armedUntil() -> Date? {
        (try? vault.locked { () -> Date? in
            guard var s = try load(), let a = s.armed else { return nil }
            if a.until > now() { return a.until }
            s.armed = nil
            try save(s)
            return nil
        }) ?? nil
    }

    /// Saves a new authenticator seed once a code proves the app was set up. `session` shows that the
    /// owner is present.
    public func enrol(seed: Data, code: String, _ session: UnlockSession) throws {
        guard let step = TOTP.match(code, seed: seed, now: now(), after: 0) else {
            throw VaultError("That code does not match. Check the time on your phone and try again.")
        }
        try vault.locked { try save(State(seed: seed, lastStep: step)) }
        vault.audit.write(.init(action: "remote-enrol", secrets: [], outcome: "ok"))
    }

    @discardableResult
    public func arm(hours: Double, _ session: UnlockSession) throws -> [String] {
        guard hours > 0, hours <= 72 else { throw VaultError("Choose between 0 and 72 hours.") }
        let records = try vault.records().filter(\.meta.remoteEnabled)
        guard !records.isEmpty else { throw VaultError("No secret is enabled for remote use.") }
        var keys: [String: Data] = [:]
        for r in records {
            let key = try vault.dataKey(r, session)
            _ = try Vault.open(r, key)
            keys[r.meta.name] = key.bytes
        }
        try vault.locked {
            guard var s = try load() else { throw VaultError("Set up an authenticator app first, in the AI Vault app.") }
            s.armed = .init(until: now().addingTimeInterval(hours * 3600), keys: keys)
            s.failures = 0
            try save(s)
        }
        let names = keys.keys.sorted()
        vault.audit.write(.init(action: "remote-arm", secrets: names, outcome: "\(hours) h"))
        return names
    }

    public func disarm() throws {
        try vault.locked {
            guard var s = try load() else { return }
            s.armed = nil
            try save(s)
        }
        vault.audit.write(.init(action: "remote-disarm", secrets: [], outcome: "ok"))
    }

    /// Spends a code and returns the data keys for `names`.
    func redeem(code: String, names: [String]) throws -> [String: SymmetricKey] {
        try vault.locked {
            guard var s = try load(), let armed = s.armed, armed.until > now() else {
                throw VaultError("Remote approval is not armed. It must be armed with Touch ID at the Mac.")
            }
            guard let step = TOTP.match(code.filter(\.isNumber), seed: s.seed, now: now(), after: s.lastStep) else {
                s.failures += 1
                let left = Self.maxFailures - s.failures
                if left <= 0 { s.armed = nil }
                try save(s)
                throw VaultError(left > 0
                    ? "Wrong, expired or already used code. \(left) attempts left."
                    : "Too many wrong codes. Remote approval is off until it is armed again at the Mac.")
            }
            s.lastStep = step
            s.failures = 0
            try save(s)
            var out: [String: SymmetricKey] = [:]
            for n in names {
                guard let k = armed.keys[n] else {
                    throw VaultError("'\(n)' was not enabled for remote use when remote approval was armed.")
                }
                out[n] = SymmetricKey(data: k)
            }
            return out
        }
    }
}
