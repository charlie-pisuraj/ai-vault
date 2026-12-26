import CryptoKit
import Foundation

public struct SecretUse: Codable, Equatable {
    public var name: String
    public var delivery: Delivery?
    public var variable: String?
    public init(name: String, delivery: Delivery? = nil, variable: String? = nil) {
        self.name = name
        self.delivery = delivery
        self.variable = variable
    }
}

public struct RunRequest: Equatable {
    public var command: [String]
    public var cwd: String
    public var secrets: [SecretUse]
    public var reason: String
    public var client: String
    public var timeout: TimeInterval?
    public var inheritStdin = false
    public init(command: [String], cwd: String, secrets: [SecretUse], reason: String, client: String,
                timeout: TimeInterval? = 120, inheritStdin: Bool = false) {
        self.command = command
        self.cwd = cwd
        self.secrets = secrets
        self.reason = reason
        self.client = client
        self.timeout = timeout
        self.inheritStdin = inheritStdin
    }
}

/// What the owner is shown before Touch ID.
public struct ApprovalPrompt {
    public struct Use: Identifiable {
        public var name: String
        public var how: String
        public var allowed: Bool
        public var id: String { name + how }
    }
    public var client: String
    public var command: String
    public var executable: String
    public var cwd: String
    public var reason: String
    public var uses: [Use]
    public var warnings: [String]
    public var canAlwaysAllow: Bool
    public init(client: String, command: String, executable: String, cwd: String, reason: String,
                uses: [Use], warnings: [String], canAlwaysAllow: Bool) {
        self.client = client
        self.command = command
        self.executable = executable
        self.cwd = cwd
        self.reason = reason
        self.uses = uses
        self.warnings = warnings
        self.canAlwaysAllow = canAlwaysAllow
    }
}

public enum ApprovalDecision { case deny, noAnswer, allowOnce, alwaysAllow }

public protocol Approver {
    /// Blocks until the owner decides. Called off the main thread.
    func ask(_ prompt: ApprovalPrompt) -> ApprovalDecision
}

/// The only path by which a secret reaches a command.
public final class Broker {
    public let vault: Vault
    public let remote: RemoteApproval
    private let approver: Approver
    private let now: () -> Date

    private struct Pending {
        var id: String
        var request: RunRequest
        var expires: Date
    }
    private var pending: Pending?
    private let lock = NSLock()

    static let captureLimit = 8 << 20
    static let outputLimit = 100_000

    public init(vault: Vault, approver: Approver, now: @escaping () -> Date = Date.init) {
        self.vault = vault
        self.approver = approver
        self.now = now
        remote = RemoteApproval(vault, now: now)
    }

    private struct Prepared {
        var request: RunRequest
        var executable: String
        var cwd: String
        var items: [(record: SecretRecord, delivery: Delivery, variable: String?, allowed: Bool)]
        var display: String { CommandPolicy.display(request.command) }
        var names: [String] { items.map(\.record.meta.name) }
        var allAllowed: Bool { items.allSatisfy(\.allowed) }
    }

    private func prepare(_ r: RunRequest) throws -> Prepared {
        guard let head = r.command.first, !head.isEmpty else { throw VaultError("The command is empty.") }
        guard !r.command.contains(where: { $0.utf8.contains(0) }) else { throw VaultError("Arguments cannot contain NUL.") }
        guard !r.secrets.isEmpty else { throw VaultError("Name at least one secret, or run the command without the vault.") }
        guard Set(r.secrets.map(\.name)).count == r.secrets.count else { throw VaultError("The same secret is listed twice.") }
        let cwd = try CommandPolicy.resolveDirectory(r.cwd)
        let exe = try CommandPolicy.resolve(head, cwd: cwd)
        let args = Array(r.command.dropFirst())
        var variables = Set<String>()
        let items = try r.secrets.map { use -> (SecretRecord, Delivery, String?, Bool) in
            let rec = try vault.record(use.name), m = rec.meta
            let how = use.delivery ?? m.delivery
            var variable: String?
            switch how {
            case .stdin: break
            case .env:
                guard let v = use.variable ?? m.envVar else {
                    throw VaultError("'\(m.name)' has no environment variable name; pass one as \"var\".")
                }
                variable = v
            case .file:
                variable = use.variable ?? m.envVar
                guard variable != nil || args.contains(where: { $0.contains("{{file:\(m.name)}}") }) else {
                    throw VaultError("For file delivery, pass \"var\" or put {{file:\(m.name)}} in an argument.")
                }
            }
            if let v = variable {
                try SecretMeta.validateEnvVar(v)
                guard v != "PATH", !v.hasPrefix("DYLD_"), variables.insert(v).inserted else {
                    throw VaultError("Cannot use \(v) for a secret here.")
                }
            }
            let ok = m.allow.contains { CommandPolicy.matches($0, executable: exe, args: args, cwd: cwd) }
            return (rec, how, variable, ok)
        }
        guard items.filter({ $0.1 == .stdin }).count <= 1 else { throw VaultError("Only one secret can go to stdin.") }
        return Prepared(request: r, executable: exe, cwd: cwd,
                        items: items.map { (record: $0.0, delivery: $0.1, variable: $0.2, allowed: $0.3) })
    }

    private func log(_ p: Prepared, _ approval: String, _ outcome: String) {
        vault.audit.write(.init(action: "run", secrets: p.names, command: p.display, cwd: p.cwd,
                                client: p.request.client, approval: approval, outcome: outcome))
    }

    // MARK: Touch ID path

    public func run(_ request: RunRequest) throws -> RunResult {
        var out = Data(), err = Data()
        var truncated = false
        let r = try run(request) { isError, d in
            func append(_ to: inout Data) {
                let room = Self.captureLimit - to.count
                if d.count > room { truncated = true }
                to += d.prefix(max(room, 0))
            }
            if isError { append(&err) } else { append(&out) }
        }
        return Self.result(r, out, err, truncated)
    }

    private static func result(_ r: (code: Int32, timedOut: Bool), _ out: Data, _ err: Data, _ truncated: Bool) -> RunResult {
        func text(_ d: Data) -> String { String(decoding: d.prefix(outputLimit), as: UTF8.self) }
        return RunResult(exitCode: r.code, stdout: text(out), stderr: text(err), timedOut: r.timedOut,
                         truncated: truncated || out.count > outputLimit || err.count > outputLimit)
    }

    /// Streams scrubbed output to `sink`.
    public func run(_ request: RunRequest, sink: @escaping (Bool, Data) -> Void) throws -> (code: Int32, timedOut: Bool) {
        let p = try prepare(request)
        var warnings: [String] = []
        if !p.allAllowed { warnings.append("This command is not on the allowed list for every secret.") }
        if let w = CommandPolicy.warning(executable: p.executable) { warnings.append(w) }
        let decision = approver.ask(ApprovalPrompt(
            client: request.client, command: p.display, executable: p.executable, cwd: p.cwd, reason: request.reason,
            uses: p.items.map { .init(name: $0.record.meta.name, how: Self.describe($0.delivery, $0.variable), allowed: $0.allowed) },
            warnings: warnings,
            // An argument containing "*" would turn into a wildcard if stored as a rule.
            canAlwaysAllow: !p.allAllowed && !request.command.contains { $0.contains("*") }))
        guard decision != .noAnswer else {
            log(p, "touch", "no answer")
            throw VaultError("Nobody answered at the Mac. If the user is away and remote approval is armed, use approval \"code\".")
        }
        guard decision != .deny else {
            log(p, "touch", "denied")
            throw VaultError("The owner denied this request.")
        }
        var values: [String: Data] = [:]
        do {
            let session = try vault.device.unlock(reason: "run \((p.executable as NSString).lastPathComponent) with \(p.names.joined(separator: ", "))")
            defer { session.end() }
            for i in p.items { values[i.record.meta.name] = try vault.value(i.record, session) }
            if decision == .alwaysAllow {
                let rule = AllowRule(argv: [p.executable] + request.command.dropFirst(), cwd: p.cwd)
                for i in p.items where !i.allowed {
                    try vault.update(i.record.meta.name, session) { $0.allow.append(rule) }
                }
            }
        } catch {
            log(p, "touch", "refused: \(error.localizedDescription)")
            throw error
        }
        return try execute(p, values, approval: "touch", sink: sink)
    }

    static func describe(_ d: Delivery, _ v: String?) -> String {
        switch d {
        case .stdin: return "standard input"
        case .env: return "environment variable \(v ?? "")"
        case .file: return v.map { "temporary file, path in \($0)" } ?? "temporary file, path in argument"
        }
    }

    // MARK: Remote path

    /// Queues a request to be approved with an authenticator code. Only one can wait at a time, so a
    /// code cannot be spent on a request other than the one just shown.
    public func queue(_ request: RunRequest) throws -> (id: String, summary: String, expires: Date) {
        let p = try prepareRemote(request)
        lock.lock()
        defer { lock.unlock() }
        if let cur = pending, cur.expires > now() {
            throw VaultError("Request \(cur.id) is still waiting for a code. Approve or cancel it first.")
        }
        let id = randomBytes(4).map { String(format: "%02x", $0) }.joined()
        let expires = now().addingTimeInterval(600)
        var kept = request
        kept.cwd = p.cwd
        kept.inheritStdin = false
        pending = Pending(id: id, request: kept, expires: expires)
        log(p, "code", "queued \(id)")
        return (id, "\(p.display)  (in \(p.cwd), using \(p.names.joined(separator: ", ")))", expires)
    }

    private func prepareRemote(_ request: RunRequest) throws -> Prepared {
        guard remote.armedUntil() != nil else {
            throw VaultError("Remote approval is not armed. It must be armed with Touch ID at the Mac.")
        }
        let p = try prepare(request)
        for i in p.items {
            guard i.record.meta.remoteEnabled else { throw VaultError("'\(i.record.meta.name)' is not enabled for remote use.") }
            guard i.allowed else {
                throw VaultError("This command is not on the allowed list for '\(i.record.meta.name)'. Remote approval only covers allowed commands.")
            }
        }
        return p
    }

    public func pendingRequest() -> (id: String, expires: Date)? {
        lock.lock()
        defer { lock.unlock() }
        guard let p = pending, p.expires > now() else { return nil }
        return (p.id, p.expires)
    }

    public func cancel(_ id: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard pending?.id == id else { return false }
        pending = nil
        return true
    }

    public func approve(_ id: String, code: String) throws -> RunResult {
        lock.lock()
        let waiting = pending
        lock.unlock()
        guard let waiting, waiting.id == id, waiting.expires > now() else {
            throw VaultError("No waiting request with id \(id). It may have expired.")
        }
        let p = try prepareRemote(waiting.request)   // policy may have changed since it was queued
        var values: [String: Data] = [:]
        do {
            let keys = try remote.redeem(code: code, names: p.names)
            _ = cancel(id)
            for i in p.items { values[i.record.meta.name] = try Vault.open(i.record, keys[i.record.meta.name]!) }
        } catch {
            log(p, "code", "refused: \(error.localizedDescription)")
            throw error
        }
        var out = Data(), err = Data()
        var truncated = false
        let r = try execute(p, values, approval: "code") { isError, d in
            func append(_ to: inout Data) {
                let room = Self.captureLimit - to.count
                if d.count > room { truncated = true }
                to += d.prefix(max(room, 0))
            }
            if isError { append(&err) } else { append(&out) }
        }
        return Self.result(r, out, err, truncated)
    }

    // MARK: Execution

    private func execute(_ p: Prepared, _ values: [String: Data], approval: String,
                         sink: @escaping (Bool, Data) -> Void) throws -> (code: Int32, timedOut: Bool) {
        var env = Runner.baseEnvironment()
        var args = Array(p.request.command.dropFirst())
        var stdin: Data?
        var tempDir: URL?
        defer { if let tempDir { try? FileManager.default.removeItem(at: tempDir) } }

        for (n, i) in p.items.enumerated() {
            let name = i.record.meta.name, value = values[name]!
            switch i.delivery {
            case .stdin: stdin = value
            case .env:
                guard let s = String(data: value, encoding: .utf8), !s.utf8.contains(0) else {
                    throw VaultError("'\(name)' is not text, so it cannot go in an environment variable.")
                }
                env[i.variable!] = s
            case .file:
                if tempDir == nil {
                    let d = FileManager.default.temporaryDirectory.appendingPathComponent("aivault-\(UUID().uuidString)")
                    try FileManager.default.createDirectory(at: d, withIntermediateDirectories: false,
                                                            attributes: [.posixPermissions: 0o700])
                    tempDir = d
                }
                let f = tempDir!.appendingPathComponent("\(n)")
                try Vault.writeFile(value, to: f)
                if let v = i.variable { env[v] = f.path }
                args = args.map { $0.replacingOccurrences(of: "{{file:\(name)}}", with: f.path) }
            }
        }
        do {
            let r = try Runner.run(
                Launch(executable: p.executable, args: args, cwd: p.cwd, env: env, stdin: stdin,
                       inheritStdin: p.request.inheritStdin, timeout: p.request.timeout),
                secrets: p.names.map { ($0, values[$0]!) }, sink: sink)
            log(p, approval, r.timedOut ? "timed out" : "exit \(r.code)")
            return r
        } catch {
            log(p, approval, "failed to start")
            throw VaultError("Could not start the command: \(error.localizedDescription)")
        }
    }
}
