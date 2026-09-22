#!/bin/bash
# ============================================================
# 部署 OpenSSF Tejolote（灵活构建观察 / 溯源生成）
# ============================================================
# Tejolote 是 OpenSSF 的构建观察器：可对任意构建命令与产物
# 生成 SLSA 溯源（in-toto attestation），无需改用特定 builder。
#
# 安装来源：https://github.com/ossf/tejolote/releases
# （本脚本从 GitHub Releases 下载 linux/amd64 预编译二进制）
#
# 用法:
#   ./scripts/deploy-tejolote.sh          # 安装到 /opt/opensca/bin
#   tejolote attest github://owner/repo/RUN_ID --slsa=0.5 --out-file=provenance.json
# ============================================================
set -euo pipefail

VERSION="${TEJOLOTE_VERSION:-latest}"
INSTALL_DIR="${TEJOLOTE_INSTALL_DIR:-/opt/opensca/bin}"
ARCH="${TEJOLOTE_ARCH:-$(uname -m)}"

case "$ARCH" in
  x86_64|amd64) DL_ARCH="amd64" ;;
  aarch64|arm64) DL_ARCH="arm64" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

mkdir -p "$INSTALL_DIR"

if [[ "$VERSION" == "latest" ]]; then
  # 解析最新版本号（不依赖 jq，用 python3）
  VERSION="$(python3 - << 'PY'
import json, urllib.request
with urllib.request.urlopen(
    "https://api.github.com/repos/ossf/tejolote/releases/latest", timeout=30
) as r:
    print(json.load(r)["tag_name"].lstrip("v"))
PY
)"
fi

URL="https://github.com/ossf/tejolote/releases/download/v${VERSION}/tejolote_${VERSION}_linux_${DL_ARCH}.tar.gz"
echo "Downloading Tejolote ${VERSION} (${DL_ARCH}) from ${URL} ..."

curl -fsSL "$URL" -o /tmp/tejolote.tar.gz
tar -xzf /tmp/tejolote.tar.gz -C /tmp

cp /tmp/tejolote "$INSTALL_DIR/tejolote"
chmod +x "$INSTALL_DIR/tejolote"
rm -f /tmp/tejolote*.tar.gz

"$INSTALL_DIR/tejolote" version

cat << 'DONE'

Tejolote 已安装。生成 SLSA 溯源示例（对当前 shell 命令的观察）:
  tejolote run --slsa=0.5 --out-file=provenance.json -- \
      bash -c "echo hello > hello.txt"
  # 产物 hello.txt 的溯源写入 provenance.json（in-toto v2 格式）
DONE