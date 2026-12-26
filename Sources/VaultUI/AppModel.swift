import AppKit
import SwiftUI
import VaultCore

public final class AppModel: ObservableObject {
    public enum Stage { case create, recover, ready }
    @Published public var stage: Stage
    @Published public var vault: Vault?
    @Published public var metas: [SecretMeta] = []
    @Published public var selection: String? { didSet { if selection != oldValue { hide() } } }
    @Published public var query = ""
    @Published public var revealed: String?
    @Published public var status = ""
    @Published public var error: String?
    @Published public var busy = false
    @Published public var armedUntil: Date?
    @Published public var enrolled = false
    private var revealedData: Data?
    private var hideTask: DispatchWorkItem?

    let dir: URL
    let states: StateStore

    public init(dir: URL, states: StateStore, vault: Vault? = nil) {
        self.dir = dir
        self.states = states
        self.vault = vault
        stage = vault != nil ? .ready : Vault.hasFiles(dir: dir) ? .recover : .create
        if vault == nil, let v = try? Vault.open(dir: dir, states: states, openDevice: EnclaveKey.open) {
            self.vault = v
            stage = .ready
        }
        refresh()
    }

    public var shown: [SecretMeta] { query.isEmpty ? metas : ((try? vault?.search(query)) ?? []) }
    public var current: SecretMeta? { metas.first { $0.name == selection } }

    public func refresh() {
        guard let vault else { return }
        do { metas = try vault.list() } catch { self.error = error.localizedDescription }
        let r = RemoteApproval(vault)
        armedUntil = r.armedUntil()
        enrolled = r.isEnrolled
    }

    func background<T>(_ work: @escaping () throws -> T, then: @escaping (T) -> Void) {
        busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            let r = Result { try work() }
            DispatchQueue.main.async {
                self.busy = false
                switch r {
                case .success(let v): then(v)
                case .failure(let e): self.error = e.localizedDescription
                }
                self.refresh()
            }
        }
    }

    /// One Touch ID check, then `work` with the unlocked key.
    func unlocked<T>(_ reason: String, _ work: @escaping (Vault, UnlockSession) throws -> T, then: @escaping (T) -> Void) {
        guard let vault else { return }
        background({
            let s = try vault.device.unlock(reason: reason)
            defer { s.end() }
            return try work(vault, s)
        }, then: then)
    }

    func reveal(_ name: String) {
        unlocked("reveal \(name)", { v, s in
            let d = try v.value(v.record(name), s)
            v.audit.write(.init(action: "reveal", secrets: [name], approval: "touch", outcome: "ok"))
            return d
        }) { d in
            guard self.selection == name else { return }
            self.revealedData = d
            self.revealed = String(data: d, encoding: .utf8) ?? "(\(d.count) bytes, not text)"
            self.status = "Hides after 30 seconds."
            let t = DispatchWorkItem { self.hide() }
            self.hideTask = t
            DispatchQueue.main.asyncAfter(deadline: .now() + 30, execute: t)
        }
    }

    func hide() {
        hideTask?.cancel()
        revealed = nil
        revealedData = nil
        status = ""
    }

    /// While the value is on screen it has already been unlocked, so copying it needs no second touch.
    func copy(_ name: String) {
        if selection == name, let d = revealedData {
            vault?.audit.write(.init(action: "copy", secrets: [name], approval: "already revealed", outcome: "ok"))
            Clipboard.copy(d)
            status = "Copied. The clipboard is cleared after 30 seconds."
            return
        }
        unlocked("copy \(name)", { v, s in
            let d = try v.value(v.record(name), s)
            v.audit.write(.init(action: "copy", secrets: [name], approval: "touch", outcome: "ok"))
            return d
        }) {
            Clipboard.copy($0)
            self.status = "Copied. The clipboard is cleared after 30 seconds."
        }
    }
}
