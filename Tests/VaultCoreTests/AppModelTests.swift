import AppKit
import XCTest
@testable import VaultCore
@testable import VaultUI

final class AppModelTests: VaultCase {
    func wait(_ what: String, _ done: () -> Bool) {
        let end = Date() + 10
        while !done(), Date() < end { RunLoop.main.run(until: Date() + 0.01) }
        XCTAssertTrue(done(), what)
    }

    func testCopyNeedsNoSecondTouchOnlyWhileRevealed() {
        let board = NSPasteboard.withUniqueName()   // never the user's own clipboard
        Clipboard.board = board
        defer { Clipboard.board = .general; board.releaseGlobally() }
        let m = AppModel(dir: dir, states: store, vault: vault)
        m.selection = "stripe/live-key"

        m.reveal("stripe/live-key")
        wait("revealed") { m.revealed == fakeStripe && !m.busy }
        XCTAssertEqual(device.unlocks, 1)
        m.copy("stripe/live-key")
        XCTAssertEqual(board.string(forType: .string), fakeStripe)
        XCTAssertEqual(device.unlocks, 1, "no second touch")

        // Another secret, or the same one after hiding, needs a touch again.
        m.copy("cloudflare/api-token")
        wait("copied other") { board.string(forType: .string) == fakeToken && !m.busy }
        XCTAssertEqual(device.unlocks, 2)
        m.hide()
        m.copy("stripe/live-key")
        wait("copied after hide") { board.string(forType: .string) == fakeStripe && !m.busy }
        XCTAssertEqual(device.unlocks, 3)

        m.reveal("stripe/live-key")
        wait("revealed again") { m.revealed != nil && !m.busy }
        m.selection = "cloudflare/api-token"
        XCTAssertNil(m.revealed, "switching secrets hides the value")
    }

    func testKeychainScopeDoesNotChangeOnceFolderExists() throws {
        for base in ["/tmp", "/private/tmp", NSTemporaryDirectory()] {
            let u = URL(fileURLWithPath: base).appendingPathComponent("aivault-scope-\(UUID().uuidString)")
            let before = Vault.scope(for: u), std = Vault.scope(for: u.standardizedFileURL)
            try FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: u) }
            XCTAssertEqual(before, std, base)
            XCTAssertEqual(before, Vault.scope(for: u), base)
            XCTAssertEqual(before, Vault.scope(for: u.standardizedFileURL), base)
        }
    }
}
