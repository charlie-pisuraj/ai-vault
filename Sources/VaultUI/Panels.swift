import AppKit
import SwiftUI
import UniformTypeIdentifiers
import VaultCore

/// Small floating windows used by the CLI and MCP server. Secrets and passphrases are typed and shown
/// here, never in a terminal, so they cannot end up in an agent's transcript.
public enum Panels {
    public static let timeout: TimeInterval = 120

    /// Shows `view` and blocks the calling (background) thread until it calls its completion, the
    /// window closes, or time runs out.
    static func present<T, V: View>(title: String, timeout: TimeInterval, closed: T, expired: T,
                                    @ViewBuilder _ view: @escaping (@escaping (T) -> Void) -> V) -> T {
        dispatchPrecondition(condition: .notOnQueue(.main))
        let done = DispatchSemaphore(value: 0)
        var result: T?
        var panel: NSPanel?
        var delegate: CloseDelegate?
        func finish(_ v: T) {
            guard result == nil else { return }
            result = v
            panel?.delegate = nil
            panel?.close()
            done.signal()
        }
        DispatchQueue.main.async {
            let p = NSPanel(contentRect: .zero, styleMask: [.titled, .closable], backing: .buffered, defer: false)
            p.title = title
            p.isReleasedWhenClosed = false
            p.level = .modalPanel
            p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            p.hidesOnDeactivate = false
            p.sharingType = .none
            let host = NSHostingView(rootView: view(finish))
            p.contentView = host
            p.setContentSize(host.fittingSize)
            delegate = CloseDelegate { finish(closed) }
            p.delegate = delegate
            p.center()
            panel = p
            Appearance.apply()
            NSApp.activate(ignoringOtherApps: true)
            p.makeKeyAndOrderFront(nil)
            DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { finish(expired) }
        }
        done.wait()
        return withExtendedLifetime(delegate) { result! }
    }

    final class CloseDelegate: NSObject, NSWindowDelegate {
        let onClose: () -> Void
        init(_ f: @escaping () -> Void) { onClose = f }
        func windowWillClose(_ n: Notification) { onClose() }
    }

    public static func confirm(title: String, message: String, detail: String, button: String) -> Bool {
        present(title: "AI Vault", timeout: timeout, closed: false, expired: false) { done in
            ConfirmView(title: title, message: message, detail: detail, button: button, done: done)
        }
    }

    public static func newSecret(name: String, description: String, client: String?, vault: Vault) -> SecretMeta? {
        present(title: "AI Vault", timeout: 600, closed: nil, expired: nil) { done in
            NewSecretForm(vault: vault, name: name, description: description, client: client, done: done)
        }
    }

    public static func passphrase(title: String) -> String? {
        present(title: "AI Vault", timeout: 600, closed: nil, expired: nil) { done in
            PassphraseEntry(title: title, done: done)
        }
    }

    public static func show(passphrase: String, title: String, message: String) {
        present(title: "AI Vault", timeout: 1800, closed: (), expired: ()) { done in
            PassphraseDisplay(title: title, message: message, passphrase: passphrase, done: { done(()) })
        }
    }
}

public struct PanelApprover: Approver {
    public init() {}
    public func ask(_ prompt: ApprovalPrompt) -> ApprovalDecision {
        Panels.present(title: "AI Vault", timeout: Panels.timeout, closed: .deny, expired: .noAnswer) { done in
            ApprovalView(prompt: prompt, done: done)
        }
    }
}

struct CodeBox: View {
    let text: String
    var body: some View {
        ScrollView {
            Text(text).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading).padding(10)
        }
        .frame(height: min(180, CGFloat(38 + 17 * (text.count / 56))))
        .background(Color(nsColor: .textBackgroundColor), in: .rect(cornerRadius: 6))
        .overlay(RoundedRectangle(cornerRadius: 6).stroke(.separator))
    }
}

public struct ApprovalView: View {
    let prompt: ApprovalPrompt
    let done: (ApprovalDecision) -> Void
    public init(prompt: ApprovalPrompt, done: @escaping (ApprovalDecision) -> Void) {
        self.prompt = prompt
        self.done = done
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("\(prompt.client) wants to run a command with your secrets").font(.headline)
                .fixedSize(horizontal: false, vertical: true)
            CodeBox(text: prompt.command)
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 6) {
                row("Program", prompt.executable)
                row("Folder", prompt.cwd)
                if !prompt.reason.isEmpty { row("Reason given", prompt.reason) }
            }
            VStack(alignment: .leading, spacing: 8) {
                ForEach(prompt.uses) { u in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Image(systemName: u.allowed ? "checkmark.circle" : "questionmark.circle")
                            .foregroundStyle(u.allowed ? .green : .orange)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(u.name).font(.system(.body, design: .monospaced))
                            Text("\(u.how), \(u.allowed ? "allowed for this command" : "not yet allowed for this command")")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            ForEach(prompt.warnings, id: \.self) { w in
                Label(w, systemImage: "exclamationmark.triangle").font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("Deny") { done(.deny) }.keyboardShortcut(.cancelAction)
                Spacer()
                if prompt.canAlwaysAllow {
                    Button { done(.alwaysAllow) } label: { Label("Always Allow This Command", systemImage: "touchid") }
                }
                Button { done(.allowOnce) } label: { Label("Allow Once", systemImage: "touchid") }
            }
        }
        .padding(20).frame(width: 520)
    }

    private func row(_ k: String, _ v: String) -> some View {
        GridRow {
            Text(k).foregroundStyle(.secondary)
            Text(v).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }.font(.callout)
    }
}

struct ConfirmView: View {
    let title, message, detail, button: String
    let done: (Bool) -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(title).font(.headline)
            Text(message).fixedSize(horizontal: false, vertical: true)
            if !detail.isEmpty { CodeBox(text: detail) }
            HStack {
                Button("Cancel") { done(false) }.keyboardShortcut(.cancelAction)
                Spacer()
                Button { done(true) } label: { Label(button, systemImage: "touchid") }
            }
        }
        .padding(20).frame(width: 460)
    }
}

struct PassphraseEntry: View {
    let title: String
    let done: (String?) -> Void
    @State private var text = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(title).font(.headline)
            SecureField("Passphrase", text: $text).onSubmit { if !text.isEmpty { done(text) } }
            HStack {
                Button("Cancel") { done(nil) }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("Continue") { if !text.isEmpty { done(text) } }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20).frame(width: 400)
    }
}

struct PassphraseDisplay: View {
    let title, message, passphrase: String
    let done: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(title).font(.headline)
            Text(message).fixedSize(horizontal: false, vertical: true)
            CodeBox(text: passphrase)
            HStack {
                Button("Copy") { Clipboard.copy(Data(passphrase.utf8)) }
                Spacer()
                Button("I Have Saved It") { done() }
            }
        }
        .padding(20).frame(width: 440)
    }
}

/// Used by the app's Add button, `aivault add` and the agent's `request_new`.
public struct NewSecretForm: View {
    let vault: Vault
    let client: String?
    let done: (SecretMeta?) -> Void
    @State private var name: String
    @State private var description: String
    @State private var envVar = ""
    @State private var tags = ""
    @State private var delivery = Delivery.env
    @State private var value = ""
    @State private var file: URL?
    @State private var error = ""

    public init(vault: Vault, name: String = "", description: String = "", client: String? = nil,
                done: @escaping (SecretMeta?) -> Void) {
        self.vault = vault
        self.client = client
        self.done = done
        _name = State(initialValue: name)
        _description = State(initialValue: description)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(client.map { "\($0) asks you to add a secret" } ?? "Add a secret").font(.headline)
            Form {
                TextField("Name", text: $name, prompt: Text("stripe/live-key"))
                TextField("Description", text: $description, prompt: Text("What it is for"))
                HStack {
                    SecureField("Value", text: $value).disabled(file != nil)
                    Button(file?.lastPathComponent ?? "From File…", action: pick)
                }
                TextField("Environment variable", text: $envVar, prompt: Text("STRIPE_API_KEY"))
                TextField("Tags", text: $tags, prompt: Text("payments, prod"))
                Picker("Usually passed as", selection: $delivery) { DeliveryOptions() }
            }
            Text("Agents can read everything here except the value.").font(.callout).foregroundStyle(.secondary)
            if !error.isEmpty { Text(error).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Button("Cancel") { done(nil) }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("Add Secret", action: save).keyboardShortcut(.defaultAction)
            }
        }
        .padding(20).frame(width: 480)
    }

    private func pick() {
        let p = NSOpenPanel()
        if p.runModal() == .OK { file = p.url }
    }

    private func save() {
        do {
            let data = try file.map { try Data(contentsOf: $0) } ?? Data(value.utf8)
            let meta = SecretMeta(name: name.trimmingCharacters(in: .whitespaces), description: description,
                                  tags: splitTags(tags), envVar: envVar.isEmpty ? nil : envVar, delivery: delivery)
            try vault.add(meta, value: data)
            value = ""
            done(meta)
        } catch { self.error = error.localizedDescription }
    }
}

struct DeliveryOptions: View {
    var body: some View {
        Text("Environment variable").tag(Delivery.env)
        Text("Standard input").tag(Delivery.stdin)
        Text("Temporary file").tag(Delivery.file)
    }
}

func splitTags(_ s: String) -> [String] {
    s.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
}

enum Clipboard {
    static let lifetime: TimeInterval = 30
    private static var mark = -1
    static var board = NSPasteboard.general

    static func copy(_ d: Data) {
        let pb = board
        pb.clearContents()
        pb.setString(String(decoding: d, as: UTF8.self), forType: .string)
        // Convention clipboard managers follow to skip an item.
        pb.setData(Data(), forType: .init("org.nspasteboard.ConcealedType"))
        mark = pb.changeCount
        let mine = mark
        DispatchQueue.main.asyncAfter(deadline: .now() + lifetime) { if mark == mine { clear() } }
    }
    static func clear() {
        if mark >= 0, board.changeCount == mark { board.clearContents() }
        mark = -1
    }
}
