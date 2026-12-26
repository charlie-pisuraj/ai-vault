import AppKit
import VaultCore
import VaultUI

let usage = """
AI Vault: run commands with secrets that agents never see.

  aivault list                          Names and descriptions
  aivault search <words>
  aivault show <name>                   Metadata and allowed commands
  aivault add [name] [--description D] [--env-var V] [--tags a,b] [--as env|stdin|file] [--stdin]
                                        Opens a window for the value, or reads it from stdin with --stdin
  aivault run [--env [VAR=]name] [--stdin name] [--file VAR=name] [--cwd DIR] [--reason R] -- <command...>
  aivault allow <name> [--cwd DIR] -- <command...>
                                        Allow a command shape. Quote '*' (one argument) and '**' (the rest)
  aivault remove <name>
  aivault export <name...> -o FILE      Encrypted bundle; the passphrase appears in a window
  aivault import FILE
  aivault remote arm [hours] | disarm | status
  aivault log
  aivault mcp                           MCP server on stdin/stdout, for AI agents

To see a value, open the AI Vault app. The command line never prints one.
"""

func out(_ s: String) { FileHandle.standardOutput.write(Data((s + "\n").utf8)) }
func complain(_ s: String) { FileHandle.standardError.write(Data(("aivault: " + s + "\n").utf8)) }

let dir = Vault.defaultDir
let states = KeychainStore(scope: Vault.scope(for: dir))
func openVault() throws -> Vault { try Vault.open(dir: dir, states: states, openDevice: EnclaveKey.open) }

struct Args {
    var rest: [String]
    var command: [String] = []
    init(_ a: [String]) {
        if let i = a.firstIndex(of: "--") {
            rest = Array(a[..<i])
            command = Array(a[(i + 1)...])
        } else { rest = a }
    }
    mutating func option(_ n: String) throws -> String? {
        guard let i = rest.firstIndex(of: n) else { return nil }
        guard i + 1 < rest.count else { throw VaultError("\(n) needs a value.") }
        let v = rest[i + 1]
        rest.removeSubrange(i...(i + 1))
        return v
    }
    mutating func flag(_ n: String) -> Bool {
        guard let i = rest.firstIndex(of: n) else { return false }
        rest.remove(at: i)
        return true
    }
    func names(_ range: ClosedRange<Int>) throws -> [String] {
        if let bad = rest.first(where: { $0.hasPrefix("-") }) { throw VaultError("Unknown option \(bad). See aivault help.") }
        guard range.contains(rest.count) else { throw VaultError("Wrong number of arguments. See aivault help.") }
        return rest
    }
}

func printMeta(_ list: [SecretMeta]) {
    for m in list { out(m.description.isEmpty ? m.name : "\(m.name)\t\(m.description)") }
}

func command(_ name: String, _ raw: [String]) throws -> Int32 {
    var a = Args(raw)
    switch name {
    case "list":
        _ = try a.names(0...0)
        printMeta(try openVault().list())
    case "search": printMeta(try openVault().search(a.rest.joined(separator: " ")))
    case "show":
        let m = try openVault().record(a.names(1...1)[0]).meta
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        out(String(decoding: try e.encode(m), as: UTF8.self))
    case "log":
        for e in try openVault().audit.recent(100).reversed() {
            let t = Date(timeIntervalSince1970: TimeInterval(e.time)).formatted(date: .numeric, time: .standard)
            out([t, e.action, e.secrets.joined(separator: ","), e.command ?? "", e.approval ?? "", e.outcome].joined(separator: "\t"))
        }
    case "add":
        let v = try openVault()
        let description = try a.option("--description") ?? "", env = try a.option("--env-var")
        let tags = try a.option("--tags")?.split(separator: ",").map(String.init) ?? [], how = try a.option("--as")
        guard let delivery = Delivery(rawValue: how ?? "env") else { throw VaultError("--as must be env, stdin or file.") }
        if a.flag("--stdin") {
            var d = FileHandle.standardInput.readDataToEndOfFile()
            if d.last == 10, !d.dropLast().contains(10) { d.removeLast() }   // the newline `echo` adds
            try v.add(SecretMeta(name: a.names(1...1)[0], description: description, tags: tags, envVar: env, delivery: delivery), value: d)
            out("Added \(a.rest[0])")
        } else {
            guard let m = Panels.newSecret(name: try a.names(0...1).first ?? "", description: description, client: nil, vault: v)
            else { throw VaultError("Cancelled.") }
            out("Added \(m.name)")
        }
    case "run":
        var uses: [SecretUse] = []
        func split(_ s: String) -> (String?, String) {
            let p = s.split(separator: "=", maxSplits: 1).map(String.init)
            return p.count == 2 ? (p[0], p[1]) : (nil, s)
        }
        while let s = try a.option("--env") { let (v, n) = split(s); uses.append(.init(name: n, delivery: .env, variable: v)) }
        while let s = try a.option("--file") { let (v, n) = split(s); uses.append(.init(name: n, delivery: .file, variable: v)) }
        while let s = try a.option("--stdin") { uses.append(.init(name: s, delivery: .stdin)) }
        let cwd = try a.option("--cwd") ?? FileManager.default.currentDirectoryPath
        let reason = try a.option("--reason") ?? ""
        _ = try a.names(0...0)
        let b = Broker(vault: try openVault(), approver: PanelApprover())
        signal(SIGINT) { _ in }   // the command gets Ctrl-C; stay alive to clean up temporary files
        return try b.run(RunRequest(command: a.command, cwd: cwd, secrets: uses, reason: reason,
                                    client: "The command line", timeout: nil, inheritStdin: true)) { isError, d in
            (isError ? FileHandle.standardError : .standardOutput).write(d)
        }.code
    case "allow":
        let v = try openVault(), cwd = try a.option("--cwd").map(CommandPolicy.resolveDirectory), n = try a.names(1...1)[0]
        guard let head = a.command.first else { throw VaultError("Put the command after --.") }
        _ = try CommandPolicy.resolve(head, cwd: "/")
        _ = try v.record(n)
        guard Panels.confirm(title: "Allow a command to use \(n)?",
                             message: "It will no longer show a warning, and it can be approved remotely if you turn that on. Location: \(cwd ?? "any folder").",
                             detail: CommandPolicy.display(a.command), button: "Allow") else { throw VaultError("Cancelled.") }
        let s = try v.device.unlock(reason: "allow a command to use \(n)")
        defer { s.end() }
        try v.update(n, s) { $0.allow.append(.init(argv: a.command, cwd: cwd)) }
        out("Allowed.")
    case "remove":
        let v = try openVault(), n = try a.names(1...1)[0]
        _ = try v.record(n)
        guard Panels.confirm(title: "Delete \(n)?", message: "This cannot be undone.", detail: "", button: "Delete")
        else { throw VaultError("Cancelled.") }
        try v.device.unlock(reason: "delete \(n)").end()
        try v.remove(n)
        out("Deleted \(n)")
    case "export":
        let v = try openVault()
        guard let file = try a.option("-o") else { throw VaultError("Name the output file with -o.") }
        let names = try a.names(1...1000)
        for n in names { _ = try v.record(n) }
        guard !FileManager.default.fileExists(atPath: file) else { throw VaultError("\(file) already exists.") }
        guard Panels.confirm(title: "Export \(names.count) secret\(names.count == 1 ? "" : "s")?",
                             message: "Anyone with the file and its passphrase can read the values.",
                             detail: names.joined(separator: "\n"), button: "Export") else { throw VaultError("Cancelled.") }
        let s = try v.device.unlock(reason: "export \(names.count) secrets")
        defer { s.end() }
        let pass = Age.generatePassphrase()
        try v.exportBundle(names, passphrase: pass, s).write(to: URL(fileURLWithPath: file), options: .withoutOverwriting)
        Panels.show(passphrase: pass, title: "Bundle saved",
                    message: "Send this passphrase to the other person by a different route than the file. It is not shown again.")
        out("Saved \(file)")
    case "import":
        let v = try openVault()
        guard let r = try ImportFlow.run(file: URL(fileURLWithPath: a.names(1...1)[0]), vault: v) else { throw VaultError("Cancelled.") }
        out(r)
    case "remote":
        let r = RemoteApproval(try openVault()), w = try a.names(1...2)
        switch w[0] {
        case "status": out(r.armedUntil().map { "Armed until \($0.formatted())" } ?? (r.isEnrolled ? "Not armed" : "Not set up. Open the AI Vault app."))
        case "disarm":
            try r.disarm()
            out("Disarmed")
        case "arm":
            guard r.isEnrolled else { throw VaultError("Set up an authenticator app first, in the AI Vault app.") }
            guard let h = Double(w.count > 1 ? w[1] : "8") else { throw VaultError("Hours must be a number.") }
            let v = try openVault(), s = try v.device.unlock(reason: "arm remote approval for \(h.formatted()) hours")
            defer { s.end() }
            out("Armed for \(h.formatted()) hours: \(try r.arm(hours: h, s).joined(separator: ", "))")
        default: throw VaultError("Use remote arm, disarm or status.")
        }
    case "mcp":
        var shared: Broker?
        let lock = NSLock()
        let server = MCPServer(broker: {
            lock.lock()
            defer { lock.unlock() }
            if let shared { return shared }
            let b = Broker(vault: try openVault(), approver: PanelApprover())
            shared = b
            return b
        }, requestNew: { n, d, c in
            guard let m = Panels.newSecret(name: n, description: d, client: c, vault: try openVault()) else {
                throw VaultError("The user closed the window without adding a secret.")
            }
            return m.name
        }, send: { FileHandle.standardOutput.write($0) })
        while let line = readLine() { if !line.isEmpty { server.receive(Data(line.utf8)) } }
    default: throw VaultError("Unknown command '\(name)'. See aivault help.")
    }
    return 0
}

let args = Array(CommandLine.arguments.dropFirst()).filter { !$0.hasPrefix("-psn_") }
let app = NSApplication.shared

switch args.first {
case nil where isatty(0) == 0 || Bundle.main.bundleIdentifier != nil && getppid() == 1:
    let delegate = AppDelegate(model: AppModel(dir: dir, states: states))
    app.setActivationPolicy(.regular)
    app.delegate = delegate
    withExtendedLifetime(delegate) { app.run() }
case nil, "help", "--help", "-h": out(usage)
default:
    app.setActivationPolicy(.accessory)
    DispatchQueue.global(qos: .userInitiated).async {
        do { exit(try command(args[0], Array(args.dropFirst()))) } catch {
            complain(error.localizedDescription)
            exit(1)
        }
    }
    app.run()
}
