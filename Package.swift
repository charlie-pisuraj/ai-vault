// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AIVault",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "VaultCore"),
        .target(name: "VaultUI", dependencies: ["VaultCore"]),
        .executableTarget(name: "aivault", dependencies: ["VaultCore", "VaultUI"]),
        .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore", "VaultUI"]),
    ],
    swiftLanguageModes: [.v5]
)
