import AppKit

/// Light, dark, or whatever macOS is set to. Applies to the app and to the approval windows.
public enum Appearance: String, CaseIterable, Identifiable {
    case system, light, dark
    public var id: Self { self }
    var title: String { ["system": "Match System", "light": "Light", "dark": "Dark"][rawValue]! }

    // A named suite, because the CLI and the app must share it.
    private static let defaults = UserDefaults(suiteName: "dev.aivault.settings")

    public static var saved: Appearance { defaults?.string(forKey: "appearance").flatMap(Self.init) ?? .system }
    public static func apply() { NSApp.appearance = saved.nsAppearance }

    var nsAppearance: NSAppearance? {
        switch self {
        case .system: nil
        case .light: NSAppearance(named: .aqua)
        case .dark: NSAppearance(named: .darkAqua)
        }
    }

    func save() {
        Self.defaults?.set(rawValue, forKey: "appearance")
        Self.apply()
    }
}
