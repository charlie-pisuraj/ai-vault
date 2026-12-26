import CryptoKit
import XCTest
@testable import VaultCore

final class VaultTests: VaultCase {
    func testNothingOnDiskContainsValues() throws {
        let all = allFiles()
        for v in [fakeStripe, fakeToken] {
            XCTAssertNil(all.range(of: Data(v.utf8)))
            XCTAssertNil(all.range(of: Data(Data(v.utf8).base64EncodedString().utf8)))
        }
        let mode = try FileManager.default.attributesOfItem(atPath: dir.path)[.posixPermissions] as! Int
        XCTAssertEqual(mode, 0o700)
    }

    func testSearch() throws {
        XCTAssertEqual(try vault.search("stripe api").first?.name, "stripe/live-key")
        XCTAssertEqual(try vault.search("workers deploy").map(\.name), ["cloudflare/api-token"])
        XCTAssertEqual(try vault.search("nothing-like-this").count, 0)
        XCTAssertEqual(try vault.search("").count, 2)
    }

    func secretFile(_ name: String) throws -> URL {
        try FileManager.default.contentsOfDirectory(at: dir.appendingPathComponent("secrets"), includingPropertiesForKeys: nil)
            .first { try String(contentsOf: $0, encoding: .utf8).contains("\"\(name)\"") }!
    }

    func testEditingPolicyOnDiskMakesSecretUnusable() throws {
        let f = try secretFile("stripe/live-key")
        let s = try String(contentsOf: f, encoding: .utf8)
        try s.replacingOccurrences(of: "\"remoteEnabled\" : false", with: "\"remoteEnabled\" : true")
            .write(to: f, atomically: true, encoding: .utf8)
        XCTAssertTrue(try vault.record("stripe/live-key").meta.remoteEnabled, "the edit took effect in metadata")
        assertFails("integrity check") { try broker.run(request(["/bin/cat"], [.init(name: "stripe/live-key")])) }
    }

    func testSwappingCiphertextBetweenSecretsFails() throws {
        var a = try vault.record("stripe/live-key")
        let b = try vault.record("cloudflare/api-token")
        a.sealed = b.sealed
        a.deviceWrap = b.deviceWrap
        try JSON.pretty.encode(a).write(to: secretFile("stripe/live-key"))
        XCTAssertThrowsError(try vault.value(vault.record("stripe/live-key"), device.unlock(reason: "")))
    }

    func testAddNeverOverwrites() {
        assertFails("already exists") { try vault.add(SecretMeta(name: "stripe/live-key"), value: Data("evil".utf8)) }
        assertFails("Secret names") { try vault.add(SecretMeta(name: "../x"), value: Data("v".utf8)) }
    }

    func testRecoveryOnNewMac() throws {
        let newStore = MemoryStore(), newDevice = SoftKey()
        assertFails("Wrong passphrase") { try Vault.recover(dir: dir, states: newStore, device: newDevice, passphrase: "nope") }
        XCTAssertNil(newStore.items["identity"])
        let v = try Vault.recover(dir: dir, states: newStore, device: newDevice, passphrase: "correct horse")
        XCTAssertEqual(try v.value(v.record("stripe/live-key"), newDevice.unlock(reason: "")), Data(fakeStripe.utf8))
        XCTAssertThrowsError(try v.value(v.record("stripe/live-key"), device.unlock(reason: "")), "old key no longer works")
    }

    func testBundleRoundTrip() throws {
        try edit("stripe/live-key") { $0.allow = [.init(argv: ["cat"])]; $0.remoteEnabled = true }
        let file = try vault.exportBundle(["stripe/live-key"], passphrase: "bundle pw", device.unlock(reason: ""), logN: 10)
        XCTAssertNil(file.range(of: Data("stripe".utf8)), "names are encrypted too")
        assertFails("Wrong passphrase") { try Vault.readBundle(file, passphrase: "x") }

        let otherDir = dir.appendingPathComponent("other"), otherKey = SoftKey()
        let other = try Vault.create(dir: otherDir, states: MemoryStore(), device: otherKey, recoveryPassphrase: "r", logN: 4)
        let b = try Vault.readBundle(file, passphrase: " bundle pw\n")
        XCTAssertEqual(b.names, ["stripe/live-key"])
        XCTAssertEqual(try other.importBundle(b).added, ["stripe/live-key"])
        XCTAssertEqual(try other.importBundle(b).skipped, ["stripe/live-key"])
        let r = try other.record("stripe/live-key")
        XCTAssertEqual(try other.value(r, otherKey.unlock(reason: "")), Data(fakeStripe.utf8))
        XCTAssertTrue(r.meta.allow.isEmpty && !r.meta.remoteEnabled, "sender's policy is not imported")
    }
}

final class PolicyTests: VaultCase {
    func allowed(_ rule: [String], _ cmd: [String], cwd: String? = nil) throws -> Bool {
        try CommandPolicy.matches(.init(argv: rule, cwd: cwd), executable: CommandPolicy.resolve(cmd[0], cwd: dir.path),
                                  args: Array(cmd.dropFirst()), cwd: dir.path)
    }

    func testMatching() throws {
        XCTAssertTrue(try allowed(["cat", "a", "*"], ["cat", "a", "b"]))
        XCTAssertFalse(try allowed(["cat", "a", "*"], ["cat", "a", "b", "c"]))
        XCTAssertFalse(try allowed(["cat", "a"], ["cat"]))
        XCTAssertTrue(try allowed(["cat", "**"], ["cat", "b", "c"]))
        XCTAssertTrue(try allowed(["cat", "**"], ["cat"]))
        XCTAssertTrue(try allowed(["cat", "--x=*"], ["cat", "--x=1"]))
        XCTAssertFalse(try allowed(["cat", "--x=*"], ["cat", "--y=1"]))
        XCTAssertFalse(try allowed(["cat"], ["ls"]))
        XCTAssertTrue(try allowed(["cat"], ["cat"], cwd: dir.path))
        XCTAssertFalse(try allowed(["cat"], ["cat"], cwd: "/usr"))
    }

    func testLookalikeProgramDoesNotMatch() throws {
        let fake = dir.appendingPathComponent("cat")
        try FileManager.default.copyItem(atPath: "/bin/echo", toPath: fake.path)
        XCTAssertFalse(try allowed(["cat"], [fake.path]))
        XCTAssertFalse(try allowed(["cat"], ["./cat"]))
        XCTAssertEqual(try CommandPolicy.resolve("cat", cwd: dir.path), "/bin/cat")
    }

    func testDisplayRevealsHiddenCharacters() {
        XCTAssertEqual(CommandPolicy.display(["a b", "x\u{202E}y", "l\nm", "it's"]), #"'a b' 'x\u{202e}y' 'l\u{a}m' 'it'\''s'"#)
        XCTAssertEqual(CommandPolicy.words(#"wrangler secret put "A B" '*'"#), ["wrangler", "secret", "put", "A B", "*"])
    }
}

final class BrokerTests: VaultCase {
    func testStdinAndEnvReachCommandAndOutputIsScrubbed() throws {
        let r = try broker.run(request(["/bin/sh", "-c", "cat; echo; echo \"$CLOUDFLARE_API_TOKEN\" >&2; printf %s \"$CLOUDFLARE_API_TOKEN\" | base64; printf %s \"$CLOUDFLARE_API_TOKEN\" | wc -c"],
                                       [.init(name: "stripe/live-key"), .init(name: "cloudflare/api-token")]))
        XCTAssertEqual(r.exitCode, 0)
        XCTAssertTrue(r.stdout.hasPrefix("[redacted:stripe/live-key]\n[redacted:cloudflare/api-token]"), r.stdout)
        XCTAssertEqual(r.stderr, "[redacted:cloudflare/api-token]\n")
        XCTAssertTrue(r.stdout.contains("\(fakeToken.count)"), "the command got the real value")
        XCTAssertEqual(device.unlocks, 1, "one touch covers the whole request")
        XCTAssertTrue(owner.prompts[0].warnings.count == 2)
        let log = try String(contentsOf: dir.appendingPathComponent("audit.jsonl"), encoding: .utf8)
        XCTAssertTrue(log.contains("exit 0") && !log.contains(fakeToken))
    }

    func testFileDeliveryIsRemovedAfterwards() throws {
        let r = try broker.run(request(["/bin/sh", "-c", "wc -c < \"$1\"; stat -f %Lp \"$1\"; echo \"$1\"", "x", "{{file:stripe/live-key}}"],
                                       [.init(name: "stripe/live-key", delivery: .file)]))
        let lines = r.stdout.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        XCTAssertEqual(lines[0], "\(fakeStripe.utf8.count)")
        XCTAssertEqual(lines[1], "600")
        XCTAssertFalse(FileManager.default.fileExists(atPath: lines[2]))
    }

    func testDenyAndFailedTouchRunNothing() throws {
        let marker = dir.appendingPathComponent("ran").path
        let req = request(["/usr/bin/touch", marker], [.init(name: "cloudflare/api-token")])
        owner.decision = .deny
        assertFails("denied") { try broker.run(req) }
        XCTAssertEqual(device.unlocks, 0)
        owner.decision = .allowOnce
        device.refuse = true
        assertFails("Touch ID") { try broker.run(req) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker))
        XCTAssertEqual(vault.audit.recent().prefix(2).map(\.outcome), ["refused: Touch ID was not confirmed", "denied"])
    }

    func testAlwaysAllowStoresExactCommandOnly() throws {
        owner.decision = .alwaysAllow
        _ = try broker.run(request(["cat", "-u"], [.init(name: "stripe/live-key")]))
        XCTAssertEqual(try vault.record("stripe/live-key").meta.allow, [.init(argv: ["/bin/cat", "-u"], cwd: dir.path)])
        owner.decision = .allowOnce
        _ = try broker.run(request(["cat", "-u"], [.init(name: "stripe/live-key")]))
        XCTAssertTrue(owner.prompts[1].uses[0].allowed && owner.prompts[1].warnings.isEmpty)
        _ = try broker.run(request(["cat", "*"], [.init(name: "stripe/live-key")]))
        XCTAssertFalse(owner.prompts[2].canAlwaysAllow)
    }

    func testRejectsBadRequestsBeforeAsking() {
        let k = SecretUse(name: "stripe/live-key"), t = SecretUse(name: "cloudflare/api-token")
        assertFails("No secret named") { try broker.run(request(["cat"], [.init(name: "nope")])) }
        assertFails("Command not found") { try broker.run(request(["no-such-cmd"], [k])) }
        assertFails("Only one secret") { try broker.run(request(["cat"], [k, .init(name: t.name, delivery: .stdin)])) }
        assertFails("listed twice") { try broker.run(request(["cat"], [k, k])) }
        assertFails("Cannot use DYLD_") { try broker.run(request(["cat"], [.init(name: t.name, variable: "DYLD_INSERT_LIBRARIES")])) }
        assertFails("at least one secret") { try broker.run(request(["cat"], [])) }
        assertFails("absolute path") { try broker.run(RunRequest(command: ["cat"], cwd: "x", secrets: [k], reason: "", client: "")) }
        XCTAssertTrue(owner.prompts.isEmpty)
    }

    func testTimeoutKillsCommand() throws {
        var r = request(["/bin/sh", "-c", "trap '' TERM; echo hi; while :; do :; done"], [.init(name: "cloudflare/api-token")])
        r.timeout = 1
        let start = Date()
        let out = try broker.run(r)
        XCTAssertTrue(out.timedOut)
        XCTAssertEqual(out.stdout, "hi\n")
        XCTAssertLessThan(Date().timeIntervalSince(start), 8)
    }

    func testLargeOutputAndUnreadStdin() throws {
        let r = try broker.run(request(["/bin/sh", "-c", "head -c 3000000 /dev/zero | tr '\\0' 'a'"], [.init(name: "stripe/live-key")]))
        XCTAssertTrue(r.truncated)
        XCTAssertEqual(r.stdout.count, Broker.outputLimit)
        XCTAssertEqual(r.exitCode, 0)
    }
}

final class RemoteTests: VaultCase {
    let seed = Data("12345678901234567890".utf8)
    let req = ["cat"]
    func code(_ offset: Int = 0) -> String { TOTP.code(seed: seed, step: TOTP.step(clock) + offset) }
    var use: [SecretUse] { [.init(name: "stripe/live-key")] }

    func arm() throws {
        try edit("stripe/live-key") { $0.allow = [.init(argv: ["cat"])]; $0.remoteEnabled = true }
        let s = try device.unlock(reason: "")
        try broker.remote.enrol(seed: seed, code: code(), s)
        try broker.remote.arm(hours: 8, s)
        clock += 60
    }

    func testCodeRunsOnceWithoutTouch() throws {
        try arm()
        let before = device.unlocks
        let q = try broker.queue(request(req, use))
        XCTAssertTrue(q.summary.contains("cat"))
        assertFails("still waiting") { try broker.queue(request(req, use)) }
        let c = code()
        let r = try broker.approve(q.id, code: c)
        XCTAssertEqual(r.stdout, "[redacted:stripe/live-key]")
        XCTAssertEqual(device.unlocks, before)
        assertFails("No waiting request") { try broker.approve(q.id, code: c) }
        let q2 = try broker.queue(request(req, use))
        assertFails("already used") { try broker.approve(q2.id, code: c) }
        clock += 30
        XCTAssertEqual(try broker.approve(q2.id, code: code()).exitCode, 0)
    }

    func testNotArmedExpiredAndDisarmed() throws {
        assertFails("not armed") { try broker.queue(request(req, use)) }
        try arm()
        clock += 8 * 3600
        assertFails("not armed") { try broker.queue(request(req, use)) }
        XCTAssertFalse(String(decoding: store.items["remote"]!, as: UTF8.self).contains("keys"), "expired keys are erased")
        try broker.remote.arm(hours: 1, device.unlock(reason: ""))
        let q = try broker.queue(request(req, use))
        try broker.remote.disarm()
        assertFails("not armed") { try broker.approve(q.id, code: code()) }
    }

    func testPolicyLimits() throws {
        try arm()
        assertFails("not on the allowed list") { try broker.queue(request(["cat", "/etc/hosts"], use)) }
        assertFails("not enabled for remote") { try broker.queue(request(["cat"], [.init(name: "cloudflare/api-token")])) }
        let q = try broker.queue(request(req, use))
        try edit("stripe/live-key") { $0.allow = [] }
        assertFails("not on the allowed list") { try broker.approve(q.id, code: code()) }
        try edit("stripe/live-key") { $0.allow = [.init(argv: ["cat"])] }
        assertFails("integrity check") { try broker.approve(q.id, code: code()) }   // edited since arming: old key is dead
    }

    func testLockoutAfterFiveWrongCodes() throws {
        try arm()
        let q = try broker.queue(request(req, use))
        let wrong = code() == "000000" ? "000001" : "000000"
        for left in [4, 3, 2, 1] { assertFails("\(left) attempts left") { try broker.approve(q.id, code: wrong) } }
        assertFails("Too many wrong codes") { try broker.approve(q.id, code: wrong) }
        assertFails("not armed") { try broker.approve(q.id, code: code()) }
    }

    func testEnrolNeedsWorkingCode() throws {
        assertFails("does not match") { try broker.remote.enrol(seed: seed, code: "12", device.unlock(reason: "")) }
        XCTAssertFalse(broker.remote.isEnrolled)
    }
}

final class MCPTests: VaultCase {
    var lines: [Data] = []
    var server: MCPServer!

    override func setUpWithError() throws {
        try super.setUpWithError()
        lines = []
        server = MCPServer(broker: { [unowned self] in broker }, requestNew: { n, _, _ in n },
                           send: { [unowned self] d in DispatchQueue.main.async { self.lines.append(d) } })
    }

    func call(_ method: String, _ params: [String: Any]) throws -> [String: Any] {
        let n = lines.count
        server.receive(try JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": 7, "method": method, "params": params]))
        let end = Date() + 20
        while lines.count == n, Date() < end { RunLoop.main.run(until: Date() + 0.01) }
        return try JSONSerialization.jsonObject(with: XCTUnwrap(lines.last)) as! [String: Any]
    }
    func tool(_ name: String, _ args: [String: Any]) throws -> (body: [String: Any], isError: Bool) {
        let r = try call("tools/call", ["name": name, "arguments": args])["result"] as! [String: Any]
        let text = (r["content"] as! [[String: Any]])[0]["text"] as! String
        return (try JSONSerialization.jsonObject(with: Data(text.utf8)) as! [String: Any], r["isError"] as! Bool)
    }

    func testHandshakeAndErrors() throws {
        let r = try call("initialize", ["protocolVersion": "2025-06-18", "clientInfo": ["name": "claude-code"]])["result"] as! [String: Any]
        XCTAssertEqual(r["protocolVersion"] as? String, "2025-06-18")
        XCTAssertNotNil(try call("nope", [:])["error"])
        XCTAssertNotNil(try call("tools/call", ["name": "get"])["error"])
        server.receive(Data("{bad".utf8))
        server.receive(Data(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.utf8))
    }

    func testAgentSessionNeverSeesAValue() throws {
        _ = try call("initialize", ["clientInfo": ["name": "claude-code"]])
        _ = try call("tools/list", [:])
        XCTAssertEqual((try tool("search", ["query": "stripe"]).body["secrets"] as! [Any]).count, 1)
        XCTAssertEqual(try tool("describe", ["name": "stripe/live-key"]).body["delivery"] as? String, "stdin")
        let r = try tool("run", ["command": ["cat"], "cwd": dir.path, "reason": "check", "secrets": [["name": "stripe/live-key"]]])
        XCTAssertFalse(r.isError)
        XCTAssertEqual(r.body["stdout"] as? String, "[redacted:stripe/live-key]")
        XCTAssertEqual(owner.prompts[0].client, "claude-code")
        XCTAssertTrue(try tool("run", ["command": "cat", "cwd": dir.path, "reason": "x", "secrets": []]).isError)
        XCTAssertTrue(try tool("run", ["command": ["cat"], "cwd": dir.path, "reason": "x", "approval": "code",
                                      "secrets": [["name": "stripe/live-key"]]]).isError, "not armed")
        let all = lines.reduce(Data(), +)
        XCTAssertNil(all.range(of: Data(fakeStripe.utf8)))
        XCTAssertNil(all.range(of: Data("sk_test".utf8)))
    }
}
