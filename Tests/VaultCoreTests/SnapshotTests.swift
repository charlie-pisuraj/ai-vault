import AppKit
import SwiftUI
import XCTest
@testable import VaultCore
@testable import VaultUI

/// Draws each window off screen. Set AIVAULT_SNAPSHOTS to a folder to keep the images.
final class SnapshotTests: VaultCase {
    @MainActor func draw<V: View>(_ name: String, _ view: V, size: NSSize? = nil) throws {
        let light = try render("\(name)-light", view, size, .aqua), dark = try render("\(name)-dark", view, size, .darkAqua)
        XCTAssertGreaterThan(light, 0.75, name)
        XCTAssertLessThan(dark, 0.35, "\(name) stays bright in dark mode")
    }

    /// Returns the brightness near the window's top-left corner.
    @MainActor func render<V: View>(_ name: String, _ view: V, _ size: NSSize?, _ look: NSAppearance.Name) throws -> CGFloat {
        let view = view.background(Color(nsColor: .windowBackgroundColor))
        let host = NSHostingView(rootView: view)
        let w = NSWindow(contentRect: .init(origin: .init(x: -5000, y: -5000), size: size ?? host.fittingSize),
                         styleMask: [.titled], backing: .buffered, defer: false)
        w.isReleasedWhenClosed = false
        w.appearance = NSAppearance(named: look)
        w.contentView = host
        w.orderFrontRegardless()
        RunLoop.main.run(until: Date() + 0.4)
        host.layoutSubtreeIfNeeded()
        let rep = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: rep)
        w.orderOut(nil)
        XCTAssertGreaterThan(rep.pixelsWide, 300)
        if let out = ProcessInfo.processInfo.environment["AIVAULT_SNAPSHOTS"] {
            try XCTUnwrap(rep.representation(using: .png, properties: [:])).write(to: URL(fileURLWithPath: out).appendingPathComponent("\(name).png"))
        }
        return try XCTUnwrap(rep.colorAt(x: 6, y: 6)?.usingColorSpace(.deviceRGB)).brightnessComponent
    }

    @MainActor func testWindowsDraw() throws {
        try edit("stripe/live-key") {
            $0.allow = [.init(argv: ["wrangler", "secret", "put", "*"], cwd: "/Users/me/code/my-worker")]
            $0.remoteEnabled = true
        }
        let model = AppModel(dir: dir, states: store, vault: vault)
        model.selection = "stripe/live-key"
        try draw("main", MainView(model: model), size: .init(width: 860, height: 540))
        try draw("edit", EditForm(model: model, meta: model.current!) {})
        try draw("remote", RemoteView(model: model) {})
        try draw("create", CreateView(model: model), size: .init(width: 860, height: 540))
        try draw("add", NewSecretForm(vault: vault, name: "openai/key", description: "For the summariser", client: "claude-code") { _ in })
        try draw("activity", ActivityView(entries: vault.audit.recent()) {})
        try draw("approve", ApprovalView(prompt: .init(
            client: "claude-code", command: "wrangler secret put STRIPE_API_KEY", executable: "/opt/homebrew/bin/wrangler",
            cwd: "/Users/me/code/my-worker", reason: "Set STRIPE_API_KEY on the my-worker Worker",
            uses: [.init(name: "cloudflare/api-token", how: "environment variable CLOUDFLARE_API_TOKEN", allowed: true),
                   .init(name: "stripe/live-key", how: "standard input", allowed: false)],
            warnings: ["This command is not on the allowed list for every secret below."], canAlwaysAllow: true)) { _ in })
    }
}
