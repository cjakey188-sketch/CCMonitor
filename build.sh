#!/bin/bash
# 编译并打包独立的「CCMonitor.app」
# 默认产出 Universal Binary (arm64 + x86_64)，支持 macOS 14+（macOS 26 自动启用原生 Liquid Glass）
set -euo pipefail

ROOT="$(CDPATH= cd "$(dirname "$0")" && pwd)"
OUT_DIR="${1:-$ROOT/build}"
APP_NAME="CCMonitor.app"
APP_BUNDLE="$OUT_DIR/$APP_NAME"
APP_VERSION="${APP_VERSION:-1.0.2}"
UNIVERSAL="${UNIVERSAL:-1}"
MIN_MACOS="${MIN_MACOS:-14.0}"

mkdir -p "$OUT_DIR"
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources/scripts"

SWIFT_SOURCES=(
    "$ROOT/app/Models.swift"
    "$ROOT/app/NetworkProbes.swift"
    "$ROOT/app/LocalAudit.swift"
    "$ROOT/app/GlassTheme.swift"
    "$ROOT/app/MonitorPanelView.swift"
    "$ROOT/app/AppMain.swift"
)
FRAMEWORKS=(-framework SwiftUI -framework AppKit -framework Network -framework UserNotifications)
MOD_CACHE="${MOD_CACHE_DIR:-/tmp/ccmonitor-module-cache}"
mkdir -p "$MOD_CACHE"

if [ "$UNIVERSAL" = "1" ]; then
    echo "▸ 编译 macOS Universal 双架构二进制 (arm64 + x86_64, macOS ${MIN_MACOS}+)..."
    BIN_TMP="$(mktemp -d)"
    trap 'rm -rf "$BIN_TMP"' EXIT
    swiftc -module-cache-path "$MOD_CACHE" -O -parse-as-library -warnings-as-errors \
        -target "arm64-apple-macos${MIN_MACOS}" \
        "${SWIFT_SOURCES[@]}" "${FRAMEWORKS[@]}" \
        -o "$BIN_TMP/CCMonitor-arm64"
    swiftc -module-cache-path "$MOD_CACHE" -O -parse-as-library -warnings-as-errors \
        -target "x86_64-apple-macos${MIN_MACOS}" \
        "${SWIFT_SOURCES[@]}" "${FRAMEWORKS[@]}" \
        -o "$BIN_TMP/CCMonitor-x86_64"
    lipo -create \
        "$BIN_TMP/CCMonitor-arm64" \
        "$BIN_TMP/CCMonitor-x86_64" \
        -output "$APP_BUNDLE/Contents/MacOS/CCMonitor"
else
    ARCH="$(uname -m)"
    echo "▸ 编译 macOS 单架构二进制 (${ARCH}-apple-macos${MIN_MACOS})..."
    swiftc -module-cache-path "$MOD_CACHE" -O -parse-as-library -warnings-as-errors \
        -target "${ARCH}-apple-macos${MIN_MACOS}" \
        "${SWIFT_SOURCES[@]}" "${FRAMEWORKS[@]}" \
        -o "$APP_BUNDLE/Contents/MacOS/CCMonitor"
fi

echo "▸ 打包独立 CLI 检测、断网与 Clash 标准分流引擎..."
cp "$ROOT/scripts/cli-guard.sh" "$APP_BUNDLE/Contents/Resources/scripts/cli-guard.sh"
cp "$ROOT/scripts/cli-netblock.py" "$APP_BUNDLE/Contents/Resources/scripts/cli-netblock.py"
cp "$ROOT/scripts/clash-standard.py" "$APP_BUNDLE/Contents/Resources/scripts/clash-standard.py"
cp "$ROOT/scripts/china-domains.json" "$APP_BUNDLE/Contents/Resources/scripts/china-domains.json"
chmod +x \
    "$APP_BUNDLE/Contents/Resources/scripts/cli-guard.sh" \
    "$APP_BUNDLE/Contents/Resources/scripts/cli-netblock.py" \
    "$APP_BUNDLE/Contents/Resources/scripts/clash-standard.py"

PNG="$ROOT/assets/icon-2048.png"
if [ -f "$PNG" ]; then
    ICON_TMP="$(mktemp -d)"
    ICONSET="$ICON_TMP/AppIcon.iconset"
    mkdir -p "$ICONSET"
    for sz in 16 32 128 256 512; do
        sips -z "$sz" "$sz" "$PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null 2>&1
        sips -z $((sz*2)) $((sz*2)) "$PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null 2>&1
    done
    cp "$ICONSET/icon_128x128@2x.png" "$APP_BUNDLE/Contents/Resources/AppIcon.png"
    if ! iconutil -c icns "$ICONSET" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns" 2>/dev/null; then
        # Fallback pure-Python Apple ICNS container packer (works inside sandbox/headless environments without IconServices XPC)
        ICONSET_DIR="$ICONSET" OUT_ICNS="$APP_BUNDLE/Contents/Resources/AppIcon.icns" python3 -B - << 'PY'
import os, struct
from pathlib import Path

iconset = Path(os.environ["ICONSET_DIR"])
out_icns = Path(os.environ["OUT_ICNS"])
chunks = [
    (b"icp4", "icon_16x16.png"),
    (b"ic11", "icon_16x16@2x.png"),
    (b"icp5", "icon_32x32.png"),
    (b"ic12", "icon_32x32@2x.png"),
    (b"ic07", "icon_128x128.png"),
    (b"ic13", "icon_128x128@2x.png"),
    (b"ic08", "icon_256x256.png"),
    (b"ic14", "icon_256x256@2x.png"),
    (b"ic09", "icon_512x512.png"),
    (b"ic10", "icon_512x512@2x.png"),
]
body = bytearray()
for ostype, fname in chunks:
    p = iconset / fname
    if p.is_file():
        data = p.read_bytes()
        body += ostype + struct.pack(">I", 8 + len(data)) + data
out_icns.write_bytes(b"icns" + struct.pack(">I", 8 + len(body)) + bytes(body))
PY
    fi
    rm -rf "$ICON_TMP"
    test -s "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

cat > "$APP_BUNDLE/Contents/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key><string>CCMonitor</string>
	<key>CFBundleIdentifier</key><string>local.ccmonitor</string>
	<key>CFBundleName</key><string>CCMonitor</string>
	<key>CFBundleDisplayName</key><string>CCMonitor</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>CFBundleShortVersionString</key><string>${APP_VERSION}</string>
	<key>CFBundleVersion</key><string>${APP_VERSION}</string>
	<key>LSMinimumSystemVersion</key><string>${MIN_MACOS}</string>
	<key>CFBundleIconFile</key><string>AppIcon</string>
	<key>NSHighResolutionCapable</key><true/>
	<key>LSUIElement</key><true/>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSExceptionDomains</key>
		<dict>
			<key>ip-api.com</key>
			<dict>
				<key>NSIncludesSubdomains</key><true/>
				<key>NSExceptionAllowsInsecureHTTPLoads</key><true/>
			</dict>
		</dict>
	</dict>
</dict>
</plist>
EOF

echo "▸ 签名并校验 App Bundle..."
codesign --force --deep -s - "$APP_BUNDLE"
codesign --verify --deep --strict "$APP_BUNDLE"

echo "✅ 构建完成: $APP_BUNDLE"
