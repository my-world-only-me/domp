#!/usr/bin/env bash
# 签发客户端证书（给需要访问 /admin 的人或机器）
#
#   ./gen-client.sh alice
#   ./gen-client.sh ci-runner DAYS=90
#
# 产出：pki/clients/<name>.crt / .key（+ .p12 方便导入浏览器）
# 交付给用户的是 .crt + .key，或 .p12（口令见输出）
set -Eeuo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PKI_DIR=${PKI_DIR:-$HERE/pki}
DAYS=${DAYS:-365}
export PKI_DIR

NAME=${1:?用法: gen-client.sh <名字>}
[[ -f $PKI_DIR/ca.key ]] || { echo "找不到 CA，先跑 ./gen-ca.sh" >&2; exit 1; }
[[ $NAME =~ ^[A-Za-z0-9._-]+$ ]] || { echo "名字只允许字母数字 . _ -" >&2; exit 1; }

mkdir -p "$PKI_DIR/clients" "$PKI_DIR/csr"

openssl genrsa -out "$PKI_DIR/clients/$NAME.key" 2048
openssl req -new -sha256 -key "$PKI_DIR/clients/$NAME.key" \
    -config "$HERE/ca.cnf" -subj "/CN=$NAME/O=domp-client" \
    -out "$PKI_DIR/csr/$NAME.csr"

openssl ca -batch -config "$HERE/ca.cnf" -extensions client_ext -days "$DAYS" \
    -in "$PKI_DIR/csr/$NAME.csr" -out "$PKI_DIR/clients/$NAME.crt" 2>&1 | sed 's/^/  /'

chmod 600 "$PKI_DIR/clients/$NAME.key"

# 打包成 p12，浏览器 / curl 都能直接用
P12_PASS=${P12_PASS:-$(openssl rand -hex 8)}
openssl pkcs12 -export \
    -inkey "$PKI_DIR/clients/$NAME.key" \
    -in    "$PKI_DIR/clients/$NAME.crt" \
    -certfile "$PKI_DIR/ca.crt" \
    -name "$NAME" -passout "pass:$P12_PASS" \
    -out   "$PKI_DIR/clients/$NAME.p12"

echo
openssl x509 -in "$PKI_DIR/clients/$NAME.crt" -noout -subject -issuer -dates
echo
echo "p12 口令：$P12_PASS"
echo "交付：pki/clients/$NAME.p12（推荐）或 $NAME.crt + $NAME.key"
