#!/bin/sh
# Copyright (c) 2026 Elvin Li (@elvin-li) — All Rights Reserved. Modification prohibited. See LICENSE.
# 本地打包脚本：语法检查 + 内嵌全等门 + 前端压缩 + Go arm64 交叉编译 + 生成 dist/ 发布包

set -eu
ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
GO_BIN="${GO:-/Users/elvin/.local/go/bin/go}"
command -v "$GO_BIN" >/dev/null 2>&1 || GO_BIN="$(command -v go || true)"
[ -n "$GO_BIN" ] || { echo "✗ 未找到 go 工具链，请设置 GO=/path/to/go" >&2; exit 1; }

echo "═══ 1. Shell 语法检查 ═══"
for f in \
    "$ROOT_DIR/install.sh" \
    "$ROOT_DIR/uninstall.sh" \
    "$ROOT_DIR/backend/api.sh" \
    "$ROOT_DIR/system/wan2admin.init" \
    "$ROOT_DIR/system/wan2admin-start.sh" \
    "$ROOT_DIR/system/wan2admin-cron.sh" \
    "$ROOT_DIR/system/shellcrash-align.sh" \
    "$ROOT_DIR"/system/central-hub/*.sh; do
    sh -n "$f"
    echo "  ✓ $(basename "$f")"
done

echo "═══ 2. 内嵌副本逐字节全等校验 ═══"
_EXT=$(mktemp)
trap 'rm -f "$_EXT"' EXIT
awk "/<<'WAN2ADMINEOF'\$/{f=1;next} /^WAN2ADMINEOF\$/{f=0} f" "$ROOT_DIR/backend/api.sh" > "$_EXT"
cmp -s "$_EXT" "$ROOT_DIR/system/wan2admin-start.sh" || { echo "✗ api.sh WAN2ADMINEOF ≠ system/wan2admin-start.sh" >&2; exit 1; }
awk "/<<'INITEOF'\$/{f=1;next} /^INITEOF\$/{f=0} f" "$ROOT_DIR/system/wan2admin-start.sh" > "$_EXT"
cmp -s "$_EXT" "$ROOT_DIR/system/wan2admin.init" || { echo "✗ wan2admin-start.sh INITEOF ≠ system/wan2admin.init" >&2; exit 1; }
echo "  ✓ 3-way heredoc equality OK"

echo "═══ 3. 前端压缩 & JS 语法校验 ═══"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/be6500-stage.XXXXXX")"
trap 'rm -rf "$_EXT" "$STAGE"' EXIT
mkdir -p "$STAGE/frontend" "$STAGE/backend" "$STAGE/system/central-hub"

"$ROOT_DIR/scripts/minify.sh" "$ROOT_DIR/frontend/index.html" "$STAGE/frontend/index.html"
"$ROOT_DIR/scripts/minify.sh" "$ROOT_DIR/frontend/style.css"  "$STAGE/frontend/style.css"
"$ROOT_DIR/scripts/minify.sh" "$ROOT_DIR/frontend/app.js"     "$STAGE/frontend/app.js"
"$ROOT_DIR/scripts/minify.sh" "$ROOT_DIR/frontend/i18n.js"   "$STAGE/frontend/i18n.js"
cp "$ROOT_DIR/frontend/qrcode.js" "$STAGE/frontend/qrcode.js"

if command -v node >/dev/null 2>&1; then
    node --check "$STAGE/frontend/app.js"
    node --check "$STAGE/frontend/i18n.js"
    echo "  ✓ 压缩后 app.js / i18n.js node --check OK"
fi

ASSET_VER=$(cat "$STAGE/frontend/app.js" "$STAGE/frontend/i18n.js" "$STAGE/frontend/style.css" "$STAGE/frontend/qrcode.js" | shasum | cut -c1-8)
sed -i.bak "s/__ASSET_VER__/$ASSET_VER/g" "$STAGE/frontend/index.html"
rm -f "$STAGE/frontend/index.html.bak"
if grep -q "__ASSET_VER__" "$STAGE/frontend/index.html"; then
    echo "✗ __ASSET_VER__ 替换失败" >&2
    exit 1
fi
echo "  ✓ ASSET_VER=${ASSET_VER}"

echo "═══ 4. 交叉编译 provider-sync (linux/arm64) ═══"
(cd "$ROOT_DIR/backend/provider-sync" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$GO_BIN" build -trimpath -ldflags='-s -w' -o "$STAGE/backend/provider-sync" .)
chmod +x "$STAGE/backend/provider-sync"
echo "  ✓ provider-sync ($(wc -c < "$STAGE/backend/provider-sync" | tr -d ' ') bytes)"

echo "═══ 5. 组装发布包 ═══"
cp "$ROOT_DIR/backend/api.sh" "$STAGE/backend/api.sh"
chmod +x "$STAGE/backend/api.sh"
cp "$ROOT_DIR/system/wan2admin.init" "$STAGE/system/"
cp "$ROOT_DIR/system/wan2admin-start.sh" "$STAGE/system/"
cp "$ROOT_DIR/system/wan2admin-cron.sh" "$STAGE/system/"
cp "$ROOT_DIR/system/shellcrash-align.sh" "$STAGE/system/"
cp "$ROOT_DIR"/system/central-hub/*.sh "$STAGE/system/central-hub/"
chmod +x "$STAGE/system/"*.sh "$STAGE/system/wan2admin.init" "$STAGE/system/central-hub/"*.sh
cp "$ROOT_DIR/LICENSE" "$STAGE/LICENSE"

mkdir -p "$ROOT_DIR/dist"
OUT_TGZ="$ROOT_DIR/dist/be6500-panel-arm64.tar.gz"
(cd "$STAGE" && COPYFILE_DISABLE=1 tar -czf "$OUT_TGZ" frontend backend system LICENSE)
(cd "$ROOT_DIR/dist" && shasum -a 256 be6500-panel-arm64.tar.gz > SHA256SUMS)
echo "  ✓ $OUT_TGZ ($(wc -c < "$OUT_TGZ" | tr -d ' ') bytes)"
cat "$ROOT_DIR/dist/SHA256SUMS"
echo "✅ 发布包构建完成"
