#!/usr/bin/env bash
# 列出已签发证书与吊销状态
#
#   ./list.sh
#
# index.txt 的格式：状态 到期时间 序列号 未知 主题
#   V = 有效，R = 已吊销
set -Eeuo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PKI_DIR=${PKI_DIR:-$HERE/pki}

[[ -f $PKI_DIR/index.txt ]] || { echo "还没有 CA（$PKI_DIR/index.txt 不存在）" >&2; exit 1; }

printf '%-4s %-16s %-20s %s\n' "状态" "到期(UTC)" "序列号" "主题"
printf '%s\n' "----------------------------------------------------------------------------"
awk -F'\t' '{
    status = ($1 == "V") ? "有效" : (($1 == "R") ? "已吊销" : $1);
    sub(/^.*CN=/, "", $6);
    sub(/\/.*/, "", $6);
    printf "%-4s %-16s %-20s %s\n", status, $2, $4, $6;
}' "$PKI_DIR/index.txt"

echo
echo "证书文件：$PKI_DIR/certs/ 与 $PKI_DIR/clients/"
