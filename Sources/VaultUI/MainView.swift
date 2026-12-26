import AppKit
import CoreImage.CIFilterBuiltins
import SwiftUI
import UniformTypeIdentifiers
import VaultCore

public struct RootView: View {
    @ObservedObject var model: AppModel
    public init(model: AppModel) { self.model = model }
    public var body: some View {
        Group {
            switch model.stage {
            case .create: CreateView(model: model)
            case .recover: RecoverView(model: model)
            case .ready: MainView(model: model)
            }
        }
        .alert("AI Vault", isPresented: .init(get: { model.error != nil }, set: { if !$0 { model.error = nil } })) {
            Button("OK") {}
        } message: { Text(model.error ?? "") }
    }
}

struct CreateView: View {
    @ObservedObject var model: AppModel
    @State private var passphrase = Age.generatePassphrase()
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Create your vault").font(.title2.bold())
            Text("Secrets are encrypted on this Mac with a key held in its Secure Enclave. Opening one needs Touch ID or your Mac password.")
            Text("Save this recovery passphrase somewhere other than this Mac. It is the only way to open the vault on another Mac, and it is not shown again.")
            CodeBox(text: passphrase)
            HStack {
                Button("Copy") { Clipboard.copy(Data(passphrase.utf8)) }
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button("I Have Saved It, Create Vault") {
                    let (dir, states, pass) = (model.dir, model.states, passphrase)
                    model.background({
                        try Vault.create(dir: dir, states: states, device: EnclaveKey.generate(), recoveryPassphrase: pass)
                    }) {
                        model.vault = $0
                        model.stage = .ready
                        passphrase = ""
                    }
                }.disabled(model.busy)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .frame(width: 460).frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct RecoverView: View {
    @ObservedObject var model: AppModel
    @State private var passphrase = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Recover your vault").font(.title2.bold())
            Text("There is a vault on this Mac, but not the key that opens it. Enter the recovery passphrase to connect it to this Mac.")
            SecureField("Recovery passphrase", text: $passphrase)
            HStack {
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button("Recover") {
                    let (dir, states, pass) = (model.dir, model.states, passphrase.trimmingCharacters(in: .whitespaces))
                    model.background({
                        try Vault.recover(dir: dir, states: states, device: EnclaveKey.generate(), passphrase: pass)
                    }) {
                        model.vault = $0
                        model.stage = .ready
                        passphrase = ""
                    }
                }.disabled(model.busy).keyboardShortcut(.defaultAction)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .frame(width: 460).frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

public struct MainView: View {
    enum Sheet: Identifiable { case add, edit, log, remote, export; var id: Self { self } }
    @ObservedObject var model: AppModel
    @State private var sheet: Sheet?
    @State private var deleting = false
    @State private var appearance = Appearance.saved
    public init(model: AppModel) { self.model = model }

    public var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                TextField("Search", text: $model.query).textFieldStyle(.roundedBorder).padding(10)
                List(model.shown, selection: $model.selection) { m in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(m.name).font(.system(.body, design: .monospaced)).lineLimit(1)
                        if !m.description.isEmpty {
                            Text(m.description).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }.padding(.vertical, 3).tag(m.name)
                }
                .overlay {
                    if model.metas.isEmpty { Text("No secrets yet").foregroundStyle(.secondary) }
                    else if model.shown.isEmpty { Text("No matches").foregroundStyle(.secondary) }
                }
            }
            .frame(minWidth: 220, idealWidth: 260, maxWidth: 360)

            Group {
                if let m = model.current { detail(m) } else {
                    Text(model.metas.isEmpty ? "Add a secret to get started." : "Select a secret.")
                        .foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .frame(minWidth: 420, maxWidth: .infinity, maxHeight: .infinity)
        }
        .toolbar {
            ToolbarItemGroup {
                Button { sheet = .add } label: { Label("Add", systemImage: "plus") }
                Button { sheet = .export } label: { Label("Share", systemImage: "square.and.arrow.up") }
                    .disabled(model.metas.isEmpty)
                Button(action: importBundle) { Label("Import", systemImage: "square.and.arrow.down") }
                Button { sheet = .remote } label: {
                    Label("Remote approval", systemImage: model.armedUntil == nil ? "iphone.slash" : "iphone.radiowaves.left.and.right")
                }
                Button { sheet = .log } label: { Label("Activity", systemImage: "list.bullet.rectangle") }
                Menu {
                    Picker("Appearance", selection: $appearance) {
                        ForEach(Appearance.allCases) { Text($0.title).tag($0) }
                    }.pickerStyle(.inline)
                } label: { Label("Appearance", systemImage: "circle.lefthalf.filled") }
            }
        }
        .onChange(of: appearance) { _, new in new.save() }
        .sheet(item: $sheet, onDismiss: model.refresh) { s in
            switch s {
            case .add: NewSecretForm(vault: model.vault!) { m in
                sheet = nil
                model.refresh()
                if let m { model.selection = m.name }
            }
            case .edit: if let m = model.current { EditForm(model: model, meta: m) { sheet = nil } }
            case .log: ActivityView(entries: model.vault!.audit.recent()) { sheet = nil }
            case .remote: RemoteView(model: model) { sheet = nil }
            case .export: ExportView(model: model) { sheet = nil }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in model.refresh() }
    }

    private func detail(_ m: SecretMeta) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(m.name).font(.system(.title3, design: .monospaced).bold()).textSelection(.enabled)
                    if !m.description.isEmpty { Text(m.description).foregroundStyle(.secondary) }
                }
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(model.revealed ?? String(repeating: "•", count: 20))
                            .font(.system(.body, design: .monospaced)).lineLimit(8).textSelection(.disabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Button { model.revealed == nil ? model.reveal(m.name) : model.hide() } label: {
                            Label(model.revealed == nil ? "Reveal" : "Hide", systemImage: model.revealed == nil ? "touchid" : "eye.slash")
                        }
                        Button { model.copy(m.name) } label: { Label("Copy", systemImage: model.revealed == nil ? "touchid" : "doc.on.doc") }
                    }
                    .disabled(model.busy)
                    .padding(10)
                    .background(Color(nsColor: .controlBackgroundColor), in: .rect(cornerRadius: 6))
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(.separator))
                    Text(model.status.isEmpty ? " " : model.status).font(.callout).foregroundStyle(.secondary)
                }
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 10) {
                    row("Passed as") { Text(["env": "Environment variable", "stdin": "Standard input", "file": "Temporary file"][m.delivery.rawValue]!) }
                    if let v = m.envVar { row("Variable") { Text(v).font(.system(.body, design: .monospaced)) } }
                    if !m.tags.isEmpty { row("Tags") { Text(m.tags.joined(separator: ", ")) } }
                    row("Allowed commands") {
                        if m.allow.isEmpty { Text("None. Every command shows a warning.") } else {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(m.allow, id: \.self) { r in
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(CommandPolicy.display(r.argv)).font(.system(.body, design: .monospaced))
                                        if let c = r.cwd { Text("in \(c)").font(.callout).foregroundStyle(.secondary) }
                                    }
                                }
                            }
                        }
                    }
                    row("Remote approval") { Text(m.remoteEnabled ? "Allowed with a code while armed" : "Off, Touch ID only") }
                }
                HStack {
                    Button("Edit…") { sheet = .edit }
                    Button("Delete…", role: .destructive) { deleting = true }
                }
            }
            .padding(20).frame(maxWidth: .infinity, alignment: .leading)
        }
        .confirmationDialog("Delete \(m.name)?", isPresented: $deleting) {
            Button("Delete", role: .destructive) {
                model.unlocked("delete \(m.name)", { v, _ in try v.remove(m.name) }) { model.selection = nil }
            }
        } message: { Text("This cannot be undone.") }
    }

    private func row<V: View>(_ k: String, @ViewBuilder _ v: () -> V) -> some View {
        GridRow {
            Text(k).foregroundStyle(.secondary)
            v().fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        }
    }

    private func importBundle() {
        let p = NSOpenPanel()
        p.message = "Choose an AI Vault bundle (.age)"
        guard p.runModal() == .OK, let url = p.url, let vault = model.vault else { return }
        model.background({
            try ImportFlow.run(file: url, vault: vault)
        }) { if let r = $0 { model.error = r } }
    }
}

public enum ImportFlow {
    /// Returns a summary, or nil if cancelled. Call off the main thread.
    public static func run(file: URL, vault: Vault) throws -> String? {
        let data = try Data(contentsOf: file)
        guard let pass = Panels.passphrase(title: "Passphrase for \(file.lastPathComponent)") else { return nil }
        let b = try Vault.readBundle(data, passphrase: pass)
        let lines = b.names.map { vault.has($0) ? "\($0)  (already exists, skipped)" : $0 }
        guard Panels.confirm(title: "Import \(b.names.count) secret\(b.names.count == 1 ? "" : "s")?",
                             message: "Imported secrets start with no allowed commands and no remote approval.",
                             detail: lines.joined(separator: "\n"), button: "Import") else { return nil }
        let r = try vault.importBundle(b)
        return "Imported \(r.added.count). Skipped \(r.skipped.count) that already existed."
    }
}

struct EditForm: View {
    struct Rule: Identifiable { let id = UUID(); var command: String; var folder: String }
    @ObservedObject var model: AppModel
    @State var meta: SecretMeta
    @State private var rules: [Rule]
    @State private var tags: String
    @State private var envVar: String
    @State private var newValue = ""
    let done: () -> Void

    init(model: AppModel, meta: SecretMeta, done: @escaping () -> Void) {
        self.model = model
        self.done = done
        _meta = State(initialValue: meta)
        _rules = State(initialValue: meta.allow.map { .init(command: CommandPolicy.display($0.argv), folder: $0.cwd ?? "") })
        _tags = State(initialValue: meta.tags.joined(separator: ", "))
        _envVar = State(initialValue: meta.envVar ?? "")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(meta.name).font(.headline)
            Form {
                TextField("Description", text: $meta.description)
                SecureField("New value", text: $newValue, prompt: Text("Leave empty to keep"))
                TextField("Environment variable", text: $envVar)
                TextField("Tags", text: $tags)
                Picker("Usually passed as", selection: $meta.delivery) { DeliveryOptions() }
                Toggle("Allow remote approval with a code", isOn: $meta.remoteEnabled)
            }
            Text("Allowed commands").font(.subheadline.bold())
            Text("Use * for any text in one argument, and ** at the end for any further arguments.").font(.callout).foregroundStyle(.secondary)
            ForEach($rules) { $r in
                HStack {
                    TextField("Command", text: $r.command, prompt: Text("wrangler secret put *")).font(.system(.body, design: .monospaced))
                    TextField("Folder", text: $r.folder, prompt: Text("Any folder")).frame(width: 150)
                    Button { rules.removeAll { $0.id == r.id } } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless).accessibilityLabel("Remove command")
                }
            }
            Button("Add Command") { rules.append(.init(command: "", folder: "")) }
            HStack {
                Button("Cancel", action: done).keyboardShortcut(.cancelAction)
                Spacer()
                Button { save() } label: { Label("Save", systemImage: "touchid") }.disabled(model.busy)
            }
        }
        .padding(20).frame(width: 560)
    }

    private func save() {
        var m = meta
        m.tags = splitTags(tags)
        m.envVar = envVar.isEmpty ? nil : envVar
        m.allow = rules.compactMap { r in
            let w = CommandPolicy.words(r.command)
            return w.isEmpty ? nil : AllowRule(argv: w, cwd: r.folder.isEmpty ? nil : r.folder)
        }
        let v = newValue.isEmpty ? nil : Data(newValue.utf8)
        model.unlocked("change \(m.name)", { vault, s in try vault.update(m.name, s, value: v) { $0 = m } }) { done() }
    }
}

struct ActivityView: View {
    let entries: [AuditEntry]
    let done: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Activity").font(.headline)
            List(Array(entries.enumerated()), id: \.offset) { _, e in
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(Date(timeIntervalSince1970: TimeInterval(e.time)), format: .dateTime.month().day().hour().minute())
                        .foregroundStyle(.secondary).frame(width: 150, alignment: .leading)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(([e.action] + e.secrets).joined(separator: " "))
                        if let c = e.command { Text(c).font(.system(.callout, design: .monospaced)).foregroundStyle(.secondary).lineLimit(2) }
                        if let c = e.client { Text("from \(c), \(e.approval ?? "")").font(.callout).foregroundStyle(.secondary) }
                    }
                    Spacer()
                    Text(e.outcome).foregroundStyle(.secondary)
                }
            }
            .overlay { if entries.isEmpty { Text("Nothing yet").foregroundStyle(.secondary) } }
            HStack { Spacer(); Button("Done", action: done).keyboardShortcut(.defaultAction) }
        }
        .padding(20).frame(width: 640, height: 460)
    }
}

struct ExportView: View {
    @ObservedObject var model: AppModel
    let done: () -> Void
    @State private var chosen = Set<String>()
    @State private var passphrase: String?
    var body: some View {
        if let passphrase {
            PassphraseDisplay(title: "Bundle saved",
                              message: "Send this passphrase to the other person by a different route than the file. It is not shown again.",
                              passphrase: passphrase, done: done)
        } else {
            VStack(alignment: .leading, spacing: 12) {
                Text("Share secrets").font(.headline)
                Text("Creates one encrypted file and a passphrase to open it.")
                List(model.metas) { m in
                    Toggle(m.name, isOn: .init(get: { chosen.contains(m.name) },
                                               set: { if $0 { chosen.insert(m.name) } else { chosen.remove(m.name) } }))
                }.frame(height: 220)
                HStack {
                    Button("Cancel", action: done).keyboardShortcut(.cancelAction)
                    Spacer()
                    if model.busy { ProgressView().controlSize(.small) }
                    Button { export() } label: { Label("Save Bundle…", systemImage: "touchid") }
                        .disabled(chosen.isEmpty || model.busy)
                }
            }.padding(20).frame(width: 440)
        }
    }

    private func export() {
        let p = NSSavePanel()
        p.nameFieldStringValue = "secrets.age"
        guard p.runModal() == .OK, let url = p.url else { return }
        let names = chosen.sorted(), pass = Age.generatePassphrase()
        model.unlocked("export \(names.count) secrets", { v, s in
            try v.exportBundle(names, passphrase: pass, s).write(to: url, options: .atomic)
        }) { passphrase = pass }
    }
}

struct RemoteView: View {
    @ObservedObject var model: AppModel
    let done: () -> Void
    @State private var seed = randomBytes(20)
    @State private var code = ""
    @State private var hours = 8.0
    @State private var renew = false

    private var names: [String] { model.metas.filter(\.remoteEnabled).map(\.name) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Remote approval").font(.headline)
            Text("When you are away, you can approve an agent's request by giving it a 6-digit code. Codes only work for secrets and commands you allowed, while armed.")
                .fixedSize(horizontal: false, vertical: true)
            if model.enrolled && !renew { arming } else { setup }
            HStack {
                if model.enrolled && !renew { Button("Set Up a New Authenticator…") { renew = true } }
                Spacer()
                Button("Done", action: done).keyboardShortcut(.cancelAction)
            }
        }
        .padding(20).frame(width: 440)
    }

    @ViewBuilder private var setup: some View {
        HStack(alignment: .top, spacing: 16) {
            if let q = Self.qr(TOTP.uri(seed: seed)) {
                Image(nsImage: q).interpolation(.none).resizable().frame(width: 150, height: 150)
                    .padding(12).background(.white, in: .rect(cornerRadius: 6))   // scanners need the white margin
                    .accessibilityLabel("Authenticator setup QR code")
            }
            VStack(alignment: .leading, spacing: 10) {
                Text("Scan this with Google Authenticator or a similar app, then enter the code it shows.")
                    .fixedSize(horizontal: false, vertical: true)
                TextField("6-digit code", text: $code)
                Button {
                    let (s, c) = (seed, code)
                    model.unlocked("set up remote approval", { v, k in try RemoteApproval(v).enrol(seed: s, code: c, k) }) {
                        code = ""
                        renew = false
                        seed = randomBytes(20)
                    }
                } label: { Label("Finish Setup", systemImage: "touchid") }.disabled(model.busy)
            }
        }
    }

    @ViewBuilder private var arming: some View {
        if names.isEmpty {
            Text("No secret allows remote approval yet. Turn it on in a secret's Edit window.")
        } else {
            Text("Secrets that can be used: \(names.joined(separator: ", "))").fixedSize(horizontal: false, vertical: true)
            if let u = model.armedUntil {
                HStack {
                    Text("Armed until \(u.formatted(date: .abbreviated, time: .shortened))")
                    Spacer()
                    Button("Disarm") {
                        guard let v = model.vault else { return }
                        model.background({ try RemoteApproval(v).disarm() }) {}
                    }
                }
            } else {
                HStack {
                    Picker("Arm for", selection: $hours) {
                        ForEach([1.0, 4, 8, 24], id: \.self) { Text("\(Int($0)) hour\($0 == 1 ? "" : "s")").tag($0) }
                    }.frame(width: 180)
                    Spacer()
                    Button {
                        let h = hours
                        model.unlocked("arm remote approval for \(Int(h)) hours", { v, s in try RemoteApproval(v).arm(hours: h, s) }) { _ in }
                    } label: { Label("Arm", systemImage: "touchid") }.disabled(model.busy)
                }
            }
        }
    }

    static func qr(_ s: String) -> NSImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(s.utf8)
        guard let o = f.outputImage?.transformed(by: .init(scaleX: 8, y: 8)),
              let cg = CIContext().createCGImage(o, from: o.extent) else { return nil }
        return NSImage(cgImage: cg, size: o.extent.size)
    }
}

public final class AppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow!
    private let model: AppModel
    public init(model: AppModel) { self.model = model }

    public func applicationDidFinishLaunching(_ n: Notification) {
        let main = NSMenu()
        func menu(_ title: String, _ items: [(String, Selector, String)]) {
            let i = NSMenuItem(), m = NSMenu(title: title)
            for (t, a, k) in items { m.addItem(withTitle: t, action: a, keyEquivalent: k) }
            i.submenu = m
            main.addItem(i)
        }
        menu("AI Vault", [("Hide AI Vault", #selector(NSApplication.hide(_:)), "h"),
                          ("Quit AI Vault", #selector(NSApplication.terminate(_:)), "q")])
        menu("Edit", [("Undo", Selector(("undo:")), "z"), ("Cut", #selector(NSText.cut(_:)), "x"),
                      ("Copy", #selector(NSText.copy(_:)), "c"), ("Paste", #selector(NSText.paste(_:)), "v"),
                      ("Select All", #selector(NSText.selectAll(_:)), "a")])
        menu("Window", [("Close", #selector(NSWindow.performClose(_:)), "w"),
                        ("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m")])
        NSApp.mainMenu = main

        Appearance.apply()
        window = NSWindow(contentRect: .init(x: 0, y: 0, width: 860, height: 540),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = "AI Vault"
        window.sharingType = .none
        window.contentViewController = NSHostingController(rootView: RootView(model: model))
        window.setContentSize(.init(width: 860, height: 540))
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
    public func applicationShouldTerminateAfterLastWindowClosed(_ a: NSApplication) -> Bool { true }
    public func applicationDidResignActive(_ n: Notification) { model.hide() }
    public func applicationWillTerminate(_ n: Notification) { Clipboard.clear() }
}
