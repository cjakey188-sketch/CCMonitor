#!/bin/bash
# 在 macOS / Linux / CI 上交叉编译打包 Windows x64 原生安装包 (Setup.exe + Portable.zip)
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_VERSION="${APP_VERSION:-1.0.4}"
DIST_DIR="${1:-$ROOT/dist}"
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
if [ -n "${DOTNET_BIN:-}" ]; then
    :
elif command -v dotnet >/dev/null 2>&1; then
    DOTNET_BIN="dotnet"
elif [ -x "/tmp/dotnet-sdk/dotnet" ]; then
    DOTNET_BIN="/tmp/dotnet-sdk/dotnet"
else
    echo "FAIL: 未找到 dotnet SDK" >&2
    exit 1
fi

mkdir -p "$DIST_DIR"
WIN_DIR="$ROOT/windows"
PUB_APP="$WIN_DIR/publish"
PUB_SETUP="$WIN_DIR/SetupWizard/publish"
rm -rf "$PUB_APP" "$PUB_SETUP" "$WIN_DIR/SetupWizard/payload.gz"

echo "▸ [1/3] 交叉编译 Windows x64 单文件主程序 CCMonitor.exe ..."
"$DOTNET_BIN" publish "$WIN_DIR/ClaudeCodeMonitor.csproj" \
    -c Release \
    -r win-x64 \
    --self-contained true \
    -p:PublishSingleFile=true \
    -p:Version="$APP_VERSION" \
    -o "$PUB_APP"

APP_EXE="$PUB_APP/CCMonitor.exe"
test -f "$APP_EXE"

PORTABLE_ZIP="CCMonitor-v${APP_VERSION}-Windows-x64-Portable.zip"
rm -f "$DIST_DIR/$PORTABLE_ZIP" "$DIST_DIR/${PORTABLE_ZIP}.sha256"
(
    cd "$PUB_APP"
    zip -q -9 "$DIST_DIR/$PORTABLE_ZIP" CCMonitor.exe
)

echo "▸ [2/3] 压缩主程序载荷并编译图形化安装向导 Setup.exe ..."
gzip -9 -c "$APP_EXE" > "$WIN_DIR/SetupWizard/payload.gz"

"$DOTNET_BIN" publish "$WIN_DIR/SetupWizard/ClaudeCodeMonitorSetup.csproj" \
    -c Release \
    -r win-x64 \
    --self-contained true \
    -p:PublishSingleFile=true \
    -p:Version="$APP_VERSION" \
    -o "$PUB_SETUP"

SETUP_NAME="CCMonitor-v${APP_VERSION}-Windows-x64-Setup.exe"
cp "$PUB_SETUP/CCMonitorSetup.exe" "$DIST_DIR/$SETUP_NAME"

# 清理中间构建目录，保持源码树干净
rm -rf "$PUB_APP" "$PUB_SETUP" "$WIN_DIR/SetupWizard/payload.gz" "$WIN_DIR/bin" "$WIN_DIR/obj" "$WIN_DIR/SetupWizard/bin" "$WIN_DIR/SetupWizard/obj"

echo "▸ [3/3] 生成 SHA-256 校验文件 ..."
(
    cd "$DIST_DIR"
    shasum -a 256 "$SETUP_NAME" > "${SETUP_NAME}.sha256"
    shasum -a 256 "$PORTABLE_ZIP" > "${PORTABLE_ZIP}.sha256"
)

echo "✅ Windows Release 安装包已生成:"
ls -lh "$DIST_DIR/$SETUP_NAME" "$DIST_DIR/$PORTABLE_ZIP"
