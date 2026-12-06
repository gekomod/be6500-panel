#!/bin/sh
# Copyright (c) 2026 Elvin Li (@elvin-li) — All Rights Reserved.
# Modification, derivative works, and commercial use are prohibited. See LICENSE.
#
# 小米 BE6500 / BE6500Pro OpenWrt SSH 一键安装脚本
# 用法（路由器 SSH 内执行）：
#   curl -fsSL https://raw.githubusercontent.com/elvin-li/be6500-panel/main/install.sh | sh
# 国内加速示例：
#   GH_PROXY="https://gh-proxy.com/" curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/elvin-li/be6500-panel/main/install.sh | sh

set -eu

REPO="elvin-li/be6500-panel"
PANEL_VERSION="${PANEL_VERSION:-v1.0.0}"
GH_PROXY="${GH_PROXY:-}"
WITH_SHELLCRASH="${WITH_SHELLCRASH:-auto}"
SHELLCRASH_SOURCE="${SHELLCRASH_SOURCE:-jsdelivr}"
PERSIST_SSH="${PERSIST_SSH:-1}"

echo "============================================================"
echo "  BE6500 Unified Panel (:7777) Installer"
echo "  Copyright (c) 2026 Elvin Li (@elvin-li) — All Rights Reserved"
echo "  仅限个人原样免费使用，禁止修改源码、去版权或商业分发"
echo "============================================================"

# 1. 环境检查
[ "$(id -u)" -eq 0 ] || { echo "✗ 请使用 root 用户运行安装脚本" >&2; exit 1; }
ARCH=$(uname -m 2>/dev/null || echo unknown)
case "$ARCH" in
    aarch64|arm64) ;;
    *) echo "⚠️ 警告: 当前架构为 $ARCH，本发布包内置的 provider-sync 针对 linux/arm64 (BE6500) 编译" ;;
esac
command -v uhttpd >/dev/null 2>&1 || { echo "✗ 缺少 /usr/sbin/uhttpd" >&2; exit 1; }
[ -d /data ] && [ -w /data ] || { echo "✗ /data 目录不可写（请确认已解锁 SSH 并挂载持久分区）" >&2; exit 1; }

# 2. 下载发布包
TMP_DIR=$(mktemp -d /tmp/be6500_install.XXXXXX)
trap 'rm -rf "$TMP_DIR"' EXIT

PKG_FILE="$TMP_DIR/be6500-panel-arm64.tar.gz"
REL_URL="${GH_PROXY}https://github.com/${REPO}/releases/download/${PANEL_VERSION}/be6500-panel-arm64.tar.gz"
RAW_URL="${GH_PROXY}https://raw.githubusercontent.com/${REPO}/main/dist/be6500-panel-arm64.tar.gz"

fetch_file() {
    _url="$1"; _out="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 10 --max-time 60 -o "$_out" "$_url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -O "$_out" "$_url"
    else
        echo "✗ 系统既无 curl 也无 wget，无法下载" >&2
        return 1
    fi
}

echo "[1/4] 下载面板安装包 (${PANEL_VERSION})..."
if ! fetch_file "$REL_URL" "$PKG_FILE" 2>/dev/null; then
    echo "  Release 下载未命中，回退 main/dist..."
    fetch_file "$RAW_URL" "$PKG_FILE" || { echo "✗ 安装包下载失败，可尝试设置 GH_PROXY=https://gh-proxy.com/ 重试" >&2; exit 1; }
fi

echo "[2/4] 解压并原子安装到持久分区 (/data)..."
UNPACK="$TMP_DIR/unpack"
mkdir -p "$UNPACK"
tar -xzf "$PKG_FILE" -C "$UNPACK"

install_atomic() {
    _src="$1"; _dst="$2"; _mode="${3:-644}"
    mkdir -p "$(dirname "$_dst")"
    cp "$_src" "${_dst}.tmp.$$"
    chmod "$_mode" "${_dst}.tmp.$$"
    mv -f "${_dst}.tmp.$$" "$_dst"
}

for f in index.html style.css app.js i18n.js qrcode.js; do
    install_atomic "$UNPACK/frontend/$f" "/data/usr/www/$f" 644
done
install_atomic "$UNPACK/LICENSE" "/data/usr/www/LICENSE" 644
install_atomic "$UNPACK/backend/api.sh" "/data/usr/www/cgi-bin/api.sh" 755
install_atomic "$UNPACK/backend/provider-sync" "/data/usr/bin/provider-sync" 755
install_atomic "$UNPACK/system/shellcrash-align.sh" "/data/usr/bin/shellcrash-align.sh" 755
install_atomic "$UNPACK/system/wan2admin-cron.sh" "/data/usr/bin/wan2admin-cron.sh" 755
install_atomic "$UNPACK/system/wan2admin-start.sh" "/data/wan2admin_init.sh" 755
install_atomic "$UNPACK/system/wan2admin.init" "/etc/init.d/wan2admin" 755

for f in "$UNPACK"/system/central-hub/*.sh; do
    [ -f "$f" ] || continue
    install_atomic "$f" "/data/usr/optimize/$(basename "$f")" 755
done

echo "[3/4] 注册持久化自启与看门狗，启动 :7777 面板..."
rm -f /data/usr/wan2admin_persist.off
/data/wan2admin_init.sh install >/tmp/wan2admin_install.log 2>&1 || true

# 集成 BE6500 SSH 永久固化（nvram + dropbear + firewall include + auto_start，绝不改 root 密码）
if [ "$PERSIST_SSH" = "1" ]; then
    mkdir -p /data/auto_ssh
    cat > /data/auto_ssh/ssh_persist.sh.tmp.$$ <<'SSHEOF'
#!/bin/sh
# BE6500 SSH 永久固化脚本（开机 / 防火墙重载自动执行，不修改系统密码）
_need_commit=0
for _kv in "ssh_en=1" "telnet_en=1" "uart_en=1" "boot_wait=on"; do
    _k=${_kv%%=*}; _v=${_kv#*=}
    if [ "$(nvram get "$_k" 2>/dev/null || true)" != "$_v" ]; then
        nvram set "${_k}=${_v}" >/dev/null 2>&1 && _need_commit=1
    fi
done
[ "$_need_commit" = "1" ] && nvram commit >/dev/null 2>&1 || true

if [ -f /etc/init.d/dropbear ]; then
    if grep -q 'channel=' /etc/init.d/dropbear 2>/dev/null && ! grep -q 'channel="debug"' /etc/init.d/dropbear 2>/dev/null; then
        sed -i 's/channel=.*/channel="debug"/g' /etc/init.d/dropbear 2>/dev/null || true
    fi
    /etc/init.d/dropbear enable >/dev/null 2>&1 || true
    pidof dropbear >/dev/null 2>&1 || /etc/init.d/dropbear start >/dev/null 2>&1 || true
fi
SSHEOF
    chmod 755 /data/auto_ssh/ssh_persist.sh.tmp.$$
    mv -f /data/auto_ssh/ssh_persist.sh.tmp.$$ /data/auto_ssh/ssh_persist.sh
    /data/auto_ssh/ssh_persist.sh || true

    if [ "$(uci -q get firewall.auto_ssh_persist.path 2>/dev/null)" != "/data/auto_ssh/ssh_persist.sh" ]; then
        uci set firewall.auto_ssh_persist=include
        uci set firewall.auto_ssh_persist.type='script'
        uci set firewall.auto_ssh_persist.path='/data/auto_ssh/ssh_persist.sh'
        uci set firewall.auto_ssh_persist.enabled='1'
        uci commit firewall >/dev/null 2>&1 || true
    fi
    [ -f /data/auto_start.sh ] || echo "#用于自定义需要开机启动的功能或者命令，会在开机后自动运行" > /data/auto_start.sh
    if ! grep -q "ssh_persist\.sh" /data/auto_start.sh 2>/dev/null; then
        [ -s /data/auto_start.sh ] && [ -n "$(tail -c 1 /data/auto_start.sh 2>/dev/null)" ] && echo >> /data/auto_start.sh
        echo "/data/auto_ssh/ssh_persist.sh >/dev/null 2>&1 & # ssh_persist" >> /data/auto_start.sh
        chmod +x /data/auto_start.sh 2>/dev/null || true
    fi
    echo "  ✓ 已启用 SSH 永久固化（/data/auto_ssh/ssh_persist.sh，不修改原 root 密码）"
fi

# 可选：自动检测或安装 ShellCrash
SC_DIR=""
for _d in /data/other_vol/ShellCrash /data/ShellCrash /etc/ShellCrash /usr/share/ShellCrash; do
    [ -x "$_d/start.sh" ] && { SC_DIR="$_d"; break; }
done

if [ -n "$SC_DIR" ]; then
    echo "  ✓ 已检测到现有 ShellCrash: $SC_DIR（已自动纳管到 :7777 网页端）"
elif [ "$WITH_SHELLCRASH" = "1" ]; then
    echo "  [可选] 正在按 WITH_SHELLCRASH=1 安装 ShellCrash..."
    [ -d /data/other_vol ] && SC_TARGET="/data/other_vol/ShellCrash" || SC_TARGET="/data/ShellCrash"
    case "$SHELLCRASH_SOURCE" in
        github)   SC_URL="https://raw.githubusercontent.com/juewuy/ShellCrash/master" ;;
        ghproxy)  SC_URL="https://gh-proxy.com/https://raw.githubusercontent.com/juewuy/ShellCrash/master" ;;
        *)        SC_URL="https://testingcf.jsdelivr.net/gh/juewuy/ShellCrash@master" ;;
    esac
    if fetch_file "${SC_URL}/ShellCrash.tar.gz" "$TMP_DIR/ShellCrash.tar.gz"; then
        mkdir -p "$SC_TARGET"
        tar -zxf "$TMP_DIR/ShellCrash.tar.gz" -C "$SC_TARGET"
        export CRASHDIR="$SC_TARGET"
        my_alias="crash"; url="$SC_URL"; release_type="master"; language="chs"; version="latest"
        . "$SC_TARGET/init.sh" >/dev/null 2>&1 || true
        CFG="$SC_TARGET/configs/ShellCrash.cfg"
        for kv in "crashcore=meta" "redir_mod=混合模式" "dns_mod=mix" "db_port=9999" "mix_port=7890" "redir_port=7892" "dns_port=1053" "userguide=1"; do
            k=${kv%%=*}
            grep -q "^${k}=" "$CFG" 2>/dev/null || echo "$kv" >> "$CFG"
        done
        [ -x "$SC_TARGET/task/task.sh" ] && "$SC_TARGET/task/task.sh" 111 >/dev/null 2>&1 || true
        echo "  ✓ ShellCrash 已安装至 $SC_TARGET（请在 :7777 网页端完成后续全图形配置）"
    else
        echo "  ⚠️ ShellCrash 下载失败，不影响面板使用；稍后可在 :7777 网页端【ShellCrash】页一键安装"
    fi
else
    echo "  ℹ️ 未检测到 ShellCrash；您可打开面板【ShellCrash】页面一键网页安装（或重跑 WITH_SHELLCRASH=1）"
fi

echo "[4/4] 本地健康校验..."
LAN_IP=$(uci -q get network.lan.ipaddr 2>/dev/null || echo "192.168.31.1")
LAN_IP=${LAN_IP%%/*}
CHK_PORT=7777
[ -f /etc/nginx/conf.d/7777.conf ] && pidof nginx >/dev/null 2>&1 && CHK_PORT=17777

PING_OK=0
if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 3 "http://127.0.0.1:${CHK_PORT}/cgi-bin/api.sh?action=ping" 2>/dev/null | grep -q '"ok":true' && PING_OK=1 || true
elif command -v wget >/dev/null 2>&1; then
    wget -q -T 3 -O - "http://127.0.0.1:${CHK_PORT}/cgi-bin/api.sh?action=ping" 2>/dev/null | grep -q '"ok":true' && PING_OK=1 || true
fi

echo ""
if [ "$PING_OK" = "1" ]; then
    echo "✅ 安装完成！面板已运行。"
else
    echo "⚠️ 安装完成，但本地健康检查未立即响应（日志见 /tmp/wan2admin_start.log）。"
fi
echo "🌐 访问地址: http://${LAN_IP}:7777"
echo "🔑 登录密码: 使用路由器系统 root / 后台密码（从不修改系统密码）"
echo "🏠 小米中枢拆包省资源: 请进入面板 -> 【小米中枢拆包】一键启用"
echo "🚀 ShellCrash 全网页管理: 请进入面板 -> 【ShellCrash】"
echo "© 2026 Elvin Li (@elvin-li) — All Rights Reserved."
