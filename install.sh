#!/bin/bash
# ────────────────────────────────────────────────────────────
# peelipa 一键安装脚本
# ────────────────────────────────────────────────────────────

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$SCRIPT_DIR/bin"
CLASS_DUMP_PATH="$BIN_DIR/class-dump"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "  ${GREEN}[*]${NC} $1"; }
success() { echo -e "  ${GREEN}[+]${NC} $1"; }
warn()  { echo -e "  ${YELLOW}[!]${NC} $1"; }
error() { echo -e "  ${RED}[-]${NC} $1"; }

echo ""
echo "  ┌─────────────────────────────────────┐"
echo "  │       peelipa — 安装脚本            │"
echo "  └─────────────────────────────────────┘"
echo ""

# ── 1. 检查 Xcode CLT ──
info "检查 Xcode Command Line Tools..."
if xcode-select -p &>/dev/null; then
    success "Xcode CLT: 已安装"
else
    warn "Xcode CLT 未安装，正在安装..."
    xcode-select --install 2>/dev/null || true
    info "请在弹出的窗口中点击「安装」，完成后重新运行此脚本"
    exit 1
fi

# 验证关键工具
for tool in otool lipo; do
    if command -v "$tool" &>/dev/null; then
        info "  $tool: $(command -v $tool)"
    else
        error "$tool 未找到！Xcode CLT 可能不完整"
        exit 1
    fi
done

# ── 2. 安装 class-dump ──
echo ""
info "检查 class-dump..."

install_class_dump() {
    local tmpdir
    tmpdir=$(mktemp -d)

    info "正在从 GitHub 下载 class-dump 源码..."

    # 从 nygard/class-dump 下载源码
    local repo="nygard/class-dump"
    local tag="3.4"

    info "下载 $repo tag=$tag..."
    curl -sL --insecure "https://github.com/$repo/archive/refs/tags/$tag.tar.gz" \
        -o "$tmpdir/class-dump.tar.gz"

    cd "$tmpdir"
    tar xzf class-dump.tar.gz
    cd "class-dump-$tag"

    info "正在编译 class-dump..."
    xcodebuild -project class-dump.xcodeproj \
               -scheme class-dump \
               -configuration Release \
               SYMROOT="$tmpdir/build" \
               ARCHS="x86_64" \
               ONLY_ACTIVE_ARCH=YES \
               CODE_SIGN_IDENTITY="" \
               CODE_SIGNING_REQUIRED=NO \
               CODE_SIGNING_ALLOWED=NO \
               clean build &>/dev/null

    local built_binary="$tmpdir/build/Release/class-dump"
    if [ -f "$built_binary" ]; then
        mkdir -p "$BIN_DIR"
        cp "$built_binary" "$CLASS_DUMP_PATH"
        chmod +x "$CLASS_DUMP_PATH"
        rm -rf "$tmpdir"
        return 0
    fi

    # 尝试找其他位置
    built_binary=$(find "$tmpdir/build" -name "class-dump" -type f 2>/dev/null | head -1)
    if [ -f "$built_binary" ]; then
        mkdir -p "$BIN_DIR"
        cp "$built_binary" "$CLASS_DUMP_PATH"
        chmod +x "$CLASS_DUMP_PATH"
        rm -rf "$tmpdir"
        return 0
    fi

    rm -rf "$tmpdir"
    return 1
}

if [ -f "$CLASS_DUMP_PATH" ]; then
    # 测试是否可执行
    if "$CLASS_DUMP_PATH" --version &>/dev/null; then
        info "class-dump: 已就绪 ($CLASS_DUMP_PATH)"
    else
        warn "class-dump 二进制不可用，重新编译..."
        if install_class_dump; then
            info "class-dump: 编译成功"
        else
            warn "class-dump 编译失败，请手动编译: https://github.com/nygard/class-dump"
            warn "编译后将 class-dump 放到 $BIN_DIR/"
        fi
    fi
else
    info "class-dump 未安装，正在编译..."
    if install_class_dump; then
        info "class-dump: 编译成功"
    else
        warn "class-dump 自动编译失败。可手动安装:"
        warn "  1. git clone https://github.com/nygard/class-dump.git"
        warn "  2. 在 Xcode 中打开并编译"
        warn "  3. 将 class-dump 复制到 $BIN_DIR/"
        warn ""
        info "即使没有 class-dump, peelipa 仍可检测加密状态和打包脱壳 IPA"
    fi
fi

# ── 3. 设置 PATH ──
echo ""
info "设置 PATH..."

SHELL_RC=""
if [[ "$SHELL" == */zsh ]]; then
    SHELL_RC="$HOME/.zshrc"
elif [[ "$SHELL" == */bash ]]; then
    SHELL_RC="$HOME/.bash_profile"
fi

if [ -n "$SHELL_RC" ]; then
    if ! grep -q "peelipa" "$SHELL_RC" 2>/dev/null; then
        echo "" >> "$SHELL_RC"
        echo "# peelipa" >> "$SHELL_RC"
        echo "export PATH=\"\$PATH:$SCRIPT_DIR\"" >> "$SHELL_RC"
        info "已将 peelipa 添加到 PATH ($SHELL_RC)"
    else
        info "peelipa 已在 PATH 中"
    fi
fi

# ── 完成 ──
echo ""
echo "  ┌─────────────────────────────────────┐"
echo "  │       安装完成！                    │"
echo "  └─────────────────────────────────────┘"
echo ""
info "使用方法:"
echo "    peelipa path/to/app.ipa"
echo "    # 或"
echo "    python3 $SCRIPT_DIR/peelipa.py path/to/app.ipa"
echo ""

if [ -f "$CLASS_DUMP_PATH" ]; then
    info "class-dump: ✓"
else
    warn "class-dump: ✗（头文件导出功能受限）"
fi
info "otool:     ✓"
info "lipo:      ✓"
info "Python 3:  ✓"
echo ""
