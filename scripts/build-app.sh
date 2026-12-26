#!/bin/bash
# Builds and signs "dist/AI Vault.app". The same binary is the app, the CLI and the MCP server.
# The signature matters: the keychain only gives the vault's keys to the program that stored them,
# and recognises that program by its signing identity.
set -euo pipefail
cd "$(dirname "$0")/.."
identity="${AIVAULT_SIGN_IDENTITY:-$(security find-identity -v -p codesigning | awk '/Developer ID Application|Apple Development/ {print $2; exit}')}"
[ -n "$identity" ] || { echo "No code signing identity found. Create one in Xcode > Settings > Accounts." >&2; exit 1; }
swift build -c release --product aivault
app="dist/AI Vault.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp "$(swift build -c release --show-bin-path)/aivault" "$app/Contents/MacOS/aivault"
cat > "$app/Contents/Info.plist" <<'P'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.aivault.app</string>
<key>CFBundleName</key><string>AI Vault</string>
<key>CFBundleExecutable</key><string>aivault</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
P
# Hardened runtime: other programs cannot inject code into this one or read its memory.
codesign --force --options runtime --timestamp=none --sign "$identity" "$app"
codesign --verify --strict "$app"
echo "Built $PWD/$app"
