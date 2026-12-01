#!/bin/bash
# 打包 macOS Release 安装镜像 (.dmg + .zip + .sha256)
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_VERSION="${APP_VERSION:-1.0.4}"
DIST_DIR="${1:-$ROOT/dist}"
APP_NAME="CCMonitor.app"
APP_BUNDLE="$ROOT/build/$APP_NAME"

if [ "${SKIP_BUILD:-0}" != "1" ] || [ ! -d "$APP_BUNDLE" ]; then
    APP_VERSION="$APP_VERSION" UNIVERSAL=1 bash "$ROOT/build.sh" "$ROOT/build"
fi

mkdir -p "$DIST_DIR"
DMG_NAME="CCMonitor-v${APP_VERSION}-macOS-Universal.dmg"
ZIP_NAME="CCMonitor-v${APP_VERSION}-macOS-Universal.zip"
DMG_PATH="$DIST_DIR/$DMG_NAME"
ZIP_PATH="$DIST_DIR/$ZIP_NAME"

rm -f "$DMG_PATH" "$ZIP_PATH" "${DMG_PATH}.sha256" "${ZIP_PATH}.sha256"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

ditto "$APP_BUNDLE" "$STAGE/$APP_NAME"
ln -s /Applications "$STAGE/Applications"

cat > "$STAGE/README - 首次打开说明.txt" << 'EOF'
CCMonitor (macOS Universal)
===========================

[English]
1. Drag "CCMonitor.app" into the "Applications" folder on the right.
2. Open-source builds use ad-hoc signing. If Gatekeeper blocks first launch:
   • Option A (Recommended): Run in Terminal:
     xattr -cr /Applications/CCMonitor.app
   • Option B: Go to "System Settings → Privacy & Security" and click "Open Anyway".
3. Once launched, a `>_` shield icon appears in your macOS menu bar:
   • Left-click: Open / hide the diagnostics dashboard (supports EN / 中文 switch)
   • Right-click: Quick re-check, pause/resume sentinel, or cut/restore CLI network

[简体中文]
1. 将「CCMonitor.app」拖入右侧「Applications」文件夹完成安装。
2. 开源版本采用本地 Ad-hoc 签名，首次打开若提示“未验证开发者 / 已损坏”：
   • 方法一（推荐）：打开终端执行以下命令后启动即可：
     xattr -cr /Applications/CCMonitor.app
   • 方法二：在「系统设置 → 隐私与安全性」底部点击「仍要打开」。
3. 启动后，系统顶部菜单栏会出现 `>_` 盾牌状态图标（面板右上角支持 EN / 中文 切换）：
   • 左键点击：呼出 / 隐藏检测主面板
   • 右键点击：快捷重新检测、开启/暂停后台哨兵、一键切断/恢复终端 CLI 联网
EOF

echo "▸ 生成拖拽安装镜像 $DMG_NAME ..."
hdiutil create \
    -volname "CCMonitor" \
    -srcfolder "$STAGE" \
    -ov \
    -format UDZO \
    "$DMG_PATH" >/dev/null

echo "▸ 生成便携归档包 $ZIP_NAME ..."
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"

(
    cd "$DIST_DIR"
    shasum -a 256 "$DMG_NAME" > "${DMG_NAME}.sha256"
    shasum -a 256 "$ZIP_NAME" > "${ZIP_NAME}.sha256"
)

echo "✅ macOS Release 安装包已生成:"
ls -lh "$DMG_PATH" "$ZIP_PATH"
