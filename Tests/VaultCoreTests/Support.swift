import CryptoKit
import Foundation
import XCTest
@testable import VaultCore

final class MemoryStore: StateStore {
    var items: [String: Data] = [:]
    func read(_ key: String) -> Data? { items[key] }
    func write(_ key: String, _ value: Data) { items[key] = value }
    func delete(_ key: String) { items[key] = nil }
}

/// Stands in for the Secure Enclave. Exists only in the test target.
final class SoftKey: DeviceKey {
    let key = P256.KeyAgreement.PrivateKey()
    var refuse = false
    var unlocks = 0
    var publicKey: P256.KeyAgreement.PublicKey { key.publicKey }
    var blob: Data { key.rawRepresentation }
    func unlock(reason: String) throws -> UnlockSession {
        if refuse { throw VaultError("Touch ID was not confirmed") }
        unlocks += 1
        return Session(key: key)
    }
    final class Session: UnlockSession {
        var key: P256.KeyAgreement.PrivateKey?
        init(key: P256.KeyAgreement.PrivateKey) { self.key = key }
        func unwrap(_ w: WrappedKey, info: Data) throws -> SymmetricKey {
            guard let key else { throw VaultError("ended") }
            return try unwrapKey(w, with: key, info: info)
        }
        func end() { key = nil }
    }
}

final class FakeOwner: Approver {
    var decision = ApprovalDecision.allowOnce
    var prompts: [ApprovalPrompt] = []
    func ask(_ p: ApprovalPrompt) -> ApprovalDecision {
        prompts.append(p)
        return decision
    }
}

let fakeStripe = "sk_test_FAKE_a8f3K+/=x92 Zq"
let fakeToken = "cf-FAKE-token-0123456789abcdef"

class VaultCase: XCTestCase {
    var dir: URL!
    var store: MemoryStore!
    var device: SoftKey!
    var vault: Vault!
    var owner: FakeOwner!
    var broker: Broker!
    var clock = Date(timeIntervalSince1970: 1_800_000_000)

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("aivault-test-\(UUID().uuidString)")
            .resolvingSymlinksInPath()
        store = MemoryStore()
        device = SoftKey()
        vault = try Vault.create(dir: dir, states: store, device: device, recoveryPassphrase: "correct horse", logN: 10)
        owner = FakeOwner()
        broker = Broker(vault: vault, approver: owner, now: { [unowned self] in clock })
        try vault.add(SecretMeta(name: "stripe/live-key", description: "Stripe API key for the shop", tags: ["payments"],
                                 envVar: "STRIPE_API_KEY", delivery: .stdin), value: Data(fakeStripe.utf8))
        try vault.add(SecretMeta(name: "cloudflare/api-token", description: "Workers deploy token",
                                 envVar: "CLOUDFLARE_API_TOKEN"), value: Data(fakeToken.utf8))
    }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    func request(_ command: [String], _ secrets: [SecretUse]) -> RunRequest {
        RunRequest(command: command, cwd: dir.path, secrets: secrets, reason: "test", client: "tests", timeout: 20)
    }
    /// Every byte the vault has written to disk.
    func allFiles() -> Data {
        var all = Data()
        for case let u as URL in FileManager.default.enumerator(at: dir, includingPropertiesForKeys: nil)! {
            if let d = try? Data(contentsOf: u) { all += d }
        }
        return all
    }
    func edit(_ name: String, _ f: (inout SecretMeta) -> Void) throws {
        let s = try device.unlock(reason: "")
        try vault.update(name, s, change: f)
    }
    func assertFails(_ contains: String, file: StaticString = #filePath, line: UInt = #line, _ body: () throws -> Any) {
        do {
            _ = try body()
            XCTFail("expected failure containing '\(contains)'", file: file, line: line)
        } catch {
            XCTAssertTrue(error.localizedDescription.contains(contains), error.localizedDescription, file: file, line: line)
        }
    }
}
