#!/bin/bash
# CCMonitor · 一键安装与标准 Clash 分流方案部署脚本 (macOS 14+)
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(pwd)"

clear
echo "=================================================="
echo "  CCMonitor · 安装与标准防漏方案部署"
echo "=================================================="
echo ""

# 1. 编译或复用已打包的 App
if [ ! -d "$ROOT/build/CCMonitor.app" ]; then
    bash "$ROOT/build.sh"
fi

# 2. 安装到 /Applications
pkill -x CCMonitor 2>/dev/null || true
pkill -x ClaudeCodeMonitor 2>/dev/null || true
TARGET_APP="/Applications/CCMonitor.app"
if [ -w "/Applications" ]; then
    rm -rf "$TARGET_APP" "/Applications/Claude Code 检测器.app"
    ditto "$ROOT/build/CCMonitor.app" "$TARGET_APP"
else
    sudo rm -rf "$TARGET_APP" "/Applications/Claude Code 检测器.app"
    sudo ditto "$ROOT/build/CCMonitor.app" "$TARGET_APP"
fi
echo "✓ 已安装到: $TARGET_APP"

# 3. 检测 Clash Verge 并一键部署内置 6 大支柱标准分流防漏方案
CLASH_DIR="$HOME/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
if [ -d "$CLASH_DIR" ]; then
    echo ""
    read -r -p "检测到 Clash Verge，是否一键写入「黄金标准防漏与国内外分流方案」(会自动备份原配置)? [Y/n] " ans
    case "${ans:-Y}" in
        [Nn]*) echo "ℹ️  已跳过写入（稍后也可随时在软件面板内点「一键套用此标准方案」）" ;;
        *)
            if bash "$TARGET_APP/Contents/Resources/scripts/cli-guard.sh" apply-standard; then
                echo "✓ 已启用全套 Clash 黄金标准分流防漏方案"
            else
                echo "⚠️  自动写入未完成，可在打开软件面板后点击「一键套用此标准方案」重试"
            fi
            ;;
    esac
fi

# 4. 启动顶部菜单栏与液态玻璃检测面板
open "$TARGET_APP"
echo ""
echo "=================================================="
echo "  ✅ 安装完成并已启动！"
echo "  顶部菜单栏已常驻状态盾牌图标（左键开面板，右键快捷操作）"
echo "=================================================="
read -n 1 -s -r -p "按任意键关闭此终端窗口..."
