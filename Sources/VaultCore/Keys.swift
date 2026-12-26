import CryptoKit
import Foundation
import LocalAuthentication

private let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

func wrapKey(_ key: SymmetricKey, to pub: P256.KeyAgreement.PublicKey, info: Data) throws -> WrappedKey {
    var sender = try HPKE.Sender(recipientKey: pub, ciphersuite: suite, info: info)
    let ct = try sender.seal(key.bytes)
    return WrappedKey(enc: sender.encapsulatedKey, ct: ct)
}

func unwrapKey<K: HPKEDiffieHellmanPrivateKey>(_ w: WrappedKey, with key: K, info: Data) throws -> SymmetricKey {
    var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: suite, info: info, encapsulatedKey: w.enc)
    return SymmetricKey(data: try recipient.open(w.ct))
}

/// A short-lived authorisation to use the device key. Created by one user-presence check.
public protocol UnlockSession: AnyObject {
    func unwrap(_ w: WrappedKey, info: Data) throws -> SymmetricKey
    func end()
}

public protocol DeviceKey {
    var publicKey: P256.KeyAgreement.PublicKey { get }
    /// Bytes from which the key can be reopened on this Mac.
    var blob: Data { get }
    func unlock(reason: String) throws -> UnlockSession
}

/// P-256 key inside the Secure Enclave. Each unlock needs Touch ID, Apple Watch or the Mac password,
/// and that is enforced by the chip, not by this code.
public struct EnclaveKey: DeviceKey {
    public let blob: Data
    public let publicKey: P256.KeyAgreement.PublicKey

    static func accessControl() throws -> SecAccessControl {
        var err: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &err)
        else { throw err!.takeRetainedValue() as Error }
        return ac
    }

    public static func generate() throws -> EnclaveKey {
        guard SecureEnclave.isAvailable else { throw VaultError("This Mac has no Secure Enclave.") }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl())
        return EnclaveKey(blob: key.dataRepresentation, publicKey: key.publicKey)
    }

    public static func open(_ blob: Data) throws -> EnclaveKey {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
        return EnclaveKey(blob: blob, publicKey: key.publicKey)
    }

    /// Blocks until the user responds. Must not be called on the main thread.
    public func unlock(reason: String) throws -> UnlockSession {
        dispatchPrecondition(condition: .notOnQueue(.main))
        let ctx = LAContext()
        let done = DispatchSemaphore(value: 0)
        var failure: Error?
        ctx.evaluateAccessControl(try Self.accessControl(), operation: .useKeyKeyExchange,
                                  localizedReason: reason) { ok, err in
            if !ok { failure = err ?? VaultError("Not authorised.") }
            done.signal()
        }
        if done.wait(timeout: .now() + 120) == .timedOut {
            ctx.invalidate()
            throw VaultError("Touch ID was not confirmed within 2 minutes.")
        }
        if let failure { throw VaultError("Touch ID was not confirmed: \(failure.localizedDescription)") }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob, authenticationContext: ctx)
        return Session(key: key, ctx: ctx)
    }

    final class Session: UnlockSession {
        private var key: SecureEnclave.P256.KeyAgreement.PrivateKey?
        private let ctx: LAContext
        init(key: SecureEnclave.P256.KeyAgreement.PrivateKey, ctx: LAContext) {
            self.key = key
            self.ctx = ctx
        }
        func unwrap(_ w: WrappedKey, info: Data) throws -> SymmetricKey {
            guard let key else { throw VaultError("Unlock session has ended.") }
            return try unwrapKey(w, with: key, info: info)
        }
        func end() {
            key = nil
            ctx.invalidate()
        }
        deinit { ctx.invalidate() }
    }
}

/// Small private state that other programs must not read or alter.
public protocol StateStore {
    func read(_ key: String) throws -> Data?
    func write(_ key: String, _ value: Data) throws
    func delete(_ key: String) throws
}

/// Login-keychain items. macOS lets only the app that created an item (matched by code signature)
/// read it without asking the user.
public struct KeychainStore: StateStore {
    let scope: String
    public init(scope: String) { self.scope = scope }

    private func query(_ key: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: "dev.aivault",
         kSecAttrAccount: "\(key):\(scope)"]
    }

    public func read(_ key: String) throws -> Data? {
        var q = query(key)
        q[kSecReturnData] = true
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        if s == errSecItemNotFound { return nil }
        try check(s)
        return out as? Data
    }

    public func write(_ key: String, _ value: Data) throws {
        let s = SecItemUpdate(query(key) as CFDictionary, [kSecValueData: value] as CFDictionary)
        if s == errSecItemNotFound {
            var q = query(key)
            q[kSecValueData] = value
            q[kSecAttrLabel] = "AI Vault (\(key))"
            try check(SecItemAdd(q as CFDictionary, nil))
        } else { try check(s) }
    }

    public func delete(_ key: String) throws {
        let s = SecItemDelete(query(key) as CFDictionary)
        if s != errSecItemNotFound { try check(s) }
    }

    private func check(_ s: OSStatus) throws {
        guard s == errSecSuccess else {
            throw VaultError("Keychain error: \(SecCopyErrorMessageString(s, nil) as String? ?? "\(s)")")
        }
    }
}
