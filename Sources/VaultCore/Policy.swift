import Foundation

public enum CommandPolicy {
    /// Commands are looked up here, never in the caller's PATH, so an agent cannot put its own
    /// `wrangler` in front of the real one.
    public static let searchPath = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]

    static let codeRunners: Set<String> = [
        "sh", "bash", "zsh", "dash", "fish", "env", "xargs", "eval", "osascript", "python", "python3", "node", "deno",
        "bun", "ruby", "perl", "php", "npx", "bunx", "uvx", "make", "ssh", "sudo", "nohup", "time",
    ]
    static let networkTools: Set<String> = ["curl", "wget", "nc", "ncat", "socat", "scp", "rsync"]

    public static func resolve(_ command: String, cwd: String) throws -> String {
        let candidates: [String]
        if command.contains("/") {
            let expanded = (command as NSString).expandingTildeInPath
            candidates = [expanded.hasPrefix("/") ? expanded : cwd + "/" + expanded]
        } else {
            candidates = searchPath.map { "\($0)/\(command)" }
        }
        for c in candidates {
            let path = URL(fileURLWithPath: c).standardizedFileURL.path
            var isDir: ObjCBool = false
            if FileManager.default.fileExists(atPath: path, isDirectory: &isDir), !isDir.boolValue,
               FileManager.default.isExecutableFile(atPath: path) { return path }
        }
        throw VaultError("Command not found: \(command). Searched \(searchPath.joined(separator: ", ")); use an absolute path for anything else.")
    }

    public static func resolveDirectory(_ cwd: String) throws -> String {
        let path = URL(fileURLWithPath: (cwd as NSString).expandingTildeInPath).resolvingSymlinksInPath().path
        var isDir: ObjCBool = false
        guard cwd.hasPrefix("/") || cwd.hasPrefix("~"),
              FileManager.default.fileExists(atPath: path, isDirectory: &isDir), isDir.boolValue
        else { throw VaultError("Working directory must be an existing absolute path: \(cwd)") }
        return path
    }

    static func matches(_ rule: AllowRule, executable: String, args: [String], cwd: String) -> Bool {
        guard let head = rule.argv.first, let exe = try? resolve(head, cwd: "/"), exe == executable else { return false }
        if let want = rule.cwd {
            guard let dir = try? resolveDirectory(want), dir == cwd else { return false }
        }
        var patterns = Array(rule.argv.dropFirst())
        if patterns.last == "**" {
            patterns.removeLast()
            guard args.count >= patterns.count else { return false }
        } else if args.count != patterns.count { return false }
        return zip(patterns, args).allSatisfy(glob)
    }

    /// Only `*` is special.
    static func glob(_ pattern: String, _ s: String) -> Bool {
        let parts = pattern.components(separatedBy: "*")
        guard parts.count > 1 else { return pattern == s }
        guard s.hasPrefix(parts[0]) else { return false }
        var rest = s.dropFirst(parts[0].count)
        for p in parts[1..<(parts.count - 1)] where !p.isEmpty {
            guard let r = rest.range(of: p) else { return false }
            rest = rest[r.upperBound...]
        }
        return rest.hasSuffix(parts.last!)
    }

    static func warning(executable: String) -> String? {
        let n = (executable as NSString).lastPathComponent
        if codeRunners.contains(n) { return "\(n) can run any code, including code that sends the secret elsewhere." }
        if networkTools.contains(n) { return "\(n) can send the secret to any server." }
        return nil
    }

    /// Shell-style rendering for people. Invisible and direction-changing characters are escaped so
    /// the text on screen cannot differ from what runs.
    public static func display(_ argv: [String]) -> String {
        argv.map { arg in
            let visible = arg.unicodeScalars.map { u -> String in
                switch u.properties.generalCategory {
                case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned, .surrogate:
                    return "\\u{\(String(u.value, radix: 16))}"
                case .spaceSeparator where u != " ":
                    return "\\u{\(String(u.value, radix: 16))}"
                default: return String(u)
                }
            }.joined()
            let plain = visible.range(of: #"^[A-Za-z0-9_@%+=:,./*-]+$"#, options: .regularExpression) != nil
            return plain ? visible : "'" + visible.replacingOccurrences(of: "'", with: #"'\''"#) + "'"
        }.joined(separator: " ")
    }

    /// Splits a typed rule into arguments, honouring quotes.
    public static func words(_ s: String) -> [String] {
        var out: [String] = [], cur = "", quote: Character?, started = false
        for c in s {
            if let q = quote {
                if c == q { quote = nil } else { cur.append(c) }
            } else if c == "'" || c == "\"" {
                quote = c
                started = true
            } else if c.isWhitespace {
                if started || !cur.isEmpty { out.append(cur) }
                cur = ""
                started = false
            } else { cur.append(c) }
        }
        if started || !cur.isEmpty { out.append(cur) }
        return out
    }
}
