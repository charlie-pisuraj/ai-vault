import Foundation

/// Model Context Protocol over stdio: one JSON-RPC message per line.
/// No tool here returns a secret value; there is deliberately nothing that could.
public final class MCPServer {
    static let versions = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
    private let broker: () throws -> Broker
    private let requestNew: (_ name: String, _ description: String, _ client: String) throws -> String
    private let send: (Data) -> Void
    private let sendLock = NSLock()
    private var client = "unknown agent"

    public init(broker: @escaping () throws -> Broker,
                requestNew: @escaping (String, String, String) throws -> String,
                send: @escaping (Data) -> Void) {
        self.broker = broker
        self.requestNew = requestNew
        self.send = send
    }

    static let instructions = """
    AI Vault holds the user's secrets. You can find secrets by description and run commands that use them, but you \
    never receive a value. Do not ask the user to paste a secret into the chat, and do not write commands that print, \
    encode or save one. Workflow: `search`, then `run` with the command as an array and the secrets by name. Prefer \
    "stdin" delivery when the command reads the value from standard input. The user confirms each run with Touch ID at \
    their Mac. If they are away from the Mac, use approval "code": tell them exactly what you queued, ask for the \
    6-digit code from their authenticator app, and pass it to `approve`. If a secret does not exist yet, call \
    `request_new` and the user types it into a window on their Mac.
    """

    static let tools: [[String: Any]] = {
        func tool(_ name: String, _ description: String, _ props: [String: Any], _ required: [String], readOnly: Bool) -> [String: Any] {
            ["name": name, "description": description,
             "inputSchema": ["type": "object", "properties": props, "required": required],
             "annotations": ["readOnlyHint": readOnly]]
        }
        let str: [String: Any] = ["type": "string"]
        return [
            tool("search", "Find secrets by name, tag or description. Returns metadata only. An empty query lists all.",
                 ["query": str], [], readOnly: true),
            tool("describe", "Show one secret's metadata: how it is delivered, which commands are allowed, whether remote approval works.",
                 ["name": str], ["name"], readOnly: true),
            tool("run", "Run a command with secrets injected by the vault. Returns the exit code and output with secret values redacted. The user must approve. No shell is involved: pipes, && and $VAR do not work.",
                 ["command": ["type": "array", "items": str, "minItems": 1, "description": "Program and arguments, e.g. [\"wrangler\",\"secret\",\"put\",\"API_KEY\"]"],
                  "cwd": ["type": "string", "description": "Absolute working directory"],
                  "secrets": ["type": "array", "minItems": 1, "items": [
                    "type": "object", "required": ["name"],
                    "properties": [
                        "name": str,
                        "as": ["type": "string", "enum": ["env", "stdin", "file"], "description": "Defaults to the secret's own setting"],
                        "var": ["type": "string", "description": "Environment variable for env, or for the file path with file. For file you can instead write {{file:SECRET_NAME}} in an argument."],
                    ]]],
                  "reason": ["type": "string", "description": "One line, shown to the user"],
                  "approval": ["type": "string", "enum": ["touch", "code"], "description": "touch: user is at the Mac (default). code: user is remote and will give you an authenticator code."],
                  "timeout_seconds": ["type": "integer", "minimum": 1, "maximum": 3600, "description": "Default 120"]],
                 ["command", "cwd", "secrets", "reason"], readOnly: false),
            tool("approve", "Approve the waiting request with the 6-digit code the user gave you. Each code works once.",
                 ["request_id": str, "code": str], ["request_id", "code"], readOnly: false),
            tool("cancel", "Cancel the waiting request.", ["request_id": str], ["request_id"], readOnly: false),
            tool("status", "Whether remote approval is armed, and any request waiting for a code.", [:], [], readOnly: true),
            tool("request_new", "Ask the user to add a secret. A window opens on their Mac where they type the value; you get only the name back.",
                 ["name": ["type": "string", "description": "Suggested name, e.g. stripe/live-key"],
                  "description": ["type": "string", "description": "What it is and where to get it"]],
                 ["name", "description"], readOnly: false),
        ]
    }()

    /// Handles one line. Tool calls run in the background so the connection stays responsive while the
    /// user decides.
    public func receive(_ line: Data) {
        guard let any = try? JSONSerialization.jsonObject(with: line) else {
            return reply(NSNull(), error: -32700, "Parse error")
        }
        guard let msg = any as? [String: Any], let method = msg["method"] as? String else {
            if let m = any as? [String: Any], m["result"] != nil || m["error"] != nil { return }
            return reply(NSNull(), error: -32600, "Invalid request")
        }
        guard let id = msg["id"], !(id is NSNull) else { return }   // notification
        let params = msg["params"] as? [String: Any] ?? [:]
        switch method {
        case "initialize":
            if let info = params["clientInfo"] as? [String: Any], let n = info["name"] as? String {
                client = CommandPolicy.display([String(n.prefix(60))])
            }
            let asked = params["protocolVersion"] as? String ?? ""
            reply(id, ["protocolVersion": Self.versions.contains(asked) ? asked : Self.versions[0],
                       "capabilities": ["tools": [String: Any]()],
                       "serverInfo": ["name": "aivault", "version": "0.1.0"],
                       "instructions": Self.instructions])
        case "ping": reply(id, [:])
        case "tools/list": reply(id, ["tools": Self.tools])
        case "tools/call":
            let name = params["name"] as? String ?? "", args = params["arguments"] as? [String: Any] ?? [:]
            guard Self.tools.contains(where: { $0["name"] as? String == name }) else {
                return reply(id, error: -32602, "Unknown tool: \(name)")
            }
            DispatchQueue.global().async { [self] in
                do { toolReply(id, try call(name, args), isError: false) } catch {
                    toolReply(id, ["error": error.localizedDescription], isError: true)
                }
            }
        default: reply(id, error: -32601, "Method not found")
        }
    }

    private func call(_ tool: String, _ a: [String: Any]) throws -> [String: Any] {
        func string(_ k: String) throws -> String {
            guard let s = a[k] as? String, !s.isEmpty else { throw VaultError("'\(k)' is required.") }
            return s
        }
        let b = try broker()
        switch tool {
        case "search":
            return ["secrets": try b.vault.search(a["query"] as? String ?? "").map {
                ["name": $0.name, "description": $0.description, "tags": $0.tags] as [String: Any]
            }]
        case "describe":
            let m = try b.vault.record(string("name")).meta
            var out: [String: Any] = [
                "name": m.name, "description": m.description, "tags": m.tags, "delivery": m.delivery.rawValue,
                "allowed_commands": m.allow.map { r -> [String: Any] in
                    var d: [String: Any] = ["command": r.argv]
                    d["cwd"] = r.cwd
                    return d
                },
                "remote_enabled": m.remoteEnabled,
            ]
            out["env_var"] = m.envVar
            return out
        case "run":
            guard let command = a["command"] as? [String] else { throw VaultError("'command' must be an array of strings.") }
            guard let list = a["secrets"] as? [[String: Any]] else { throw VaultError("'secrets' must be an array of objects.") }
            let uses = try list.map { s -> SecretUse in
                guard let n = s["name"] as? String else { throw VaultError("Each secret needs a 'name'.") }
                let how = try (s["as"] as? String).map { v -> Delivery in
                    guard let d = Delivery(rawValue: v) else { throw VaultError("'as' must be env, stdin or file.") }
                    return d
                }
                return SecretUse(name: n, delivery: how, variable: s["var"] as? String)
            }
            let timeout = min(max(a["timeout_seconds"] as? Double ?? 120, 1), 3600)
            let req = try RunRequest(command: command, cwd: string("cwd"), secrets: uses, reason: string("reason"),
                                     client: client, timeout: timeout)
            if a["approval"] as? String == "code" {
                let q = try b.queue(req)
                return ["status": "pending", "request_id": q.id, "queued": q.summary,
                        "expires_at": ISO8601DateFormatter().string(from: q.expires),
                        "next": "Tell the user exactly what is queued, ask for a 6-digit code, then call approve."]
            }
            return Self.encode(try b.run(req))
        case "approve": return Self.encode(try b.approve(string("request_id"), code: string("code")))
        case "cancel": return ["cancelled": b.cancel(try string("request_id"))]
        case "status":
            var out: [String: Any] = ["remote_armed": false]
            if let u = b.remote.armedUntil() {
                out["remote_armed"] = true
                out["armed_until"] = ISO8601DateFormatter().string(from: u)
            }
            out["waiting_request"] = b.pendingRequest()?.id
            return out
        case "request_new":
            return ["status": "added", "name": try requestNew(string("name"), string("description"), client)]
        default: throw VaultError("Unknown tool.")
        }
    }

    private static func encode(_ r: RunResult) -> [String: Any] {
        ["status": r.timedOut ? "timed_out" : "finished", "exit_code": Int(r.exitCode), "stdout": r.stdout,
         "stderr": r.stderr, "truncated": r.truncated]
    }

    private func toolReply(_ id: Any, _ body: [String: Any], isError: Bool) {
        let text = (try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes]))
            .map { String(decoding: $0, as: UTF8.self) } ?? "{}"
        reply(id, ["content": [["type": "text", "text": text]], "isError": isError])
    }
    private func reply(_ id: Any, _ result: [String: Any]) { write(["jsonrpc": "2.0", "id": id, "result": result]) }
    private func reply(_ id: Any, error: Int, _ message: String) {
        write(["jsonrpc": "2.0", "id": id, "error": ["code": error, "message": message]])
    }
    private func write(_ obj: [String: Any]) {
        guard var d = try? JSONSerialization.data(withJSONObject: obj, options: .withoutEscapingSlashes) else { return }
        d.append(10)
        sendLock.lock()
        send(d)
        sendLock.unlock()
    }
}
