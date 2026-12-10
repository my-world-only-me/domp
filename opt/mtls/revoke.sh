#!/usr/bin/env bash
# 吊销一张客户端证书，并重新生成 CRL
#
#   ./revoke.sh alice
#
# 注意：nginx 只会在握手时读 crl.pem，所以还要 ./deploy.sh + nginx -s reload
set -Eeuo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PKI_DIR=${PKI_DIR:-$HERE/pki}
export PKI_DIR

NAME=${1:?用法: revoke.sh <名字>}
CRT="$PKI_DIR/clients/$NAME.crt"
[[ -f $CRT ]] || { echo "找不到 $CRT" >&2; exit 1; }

openssl ca -batch -config "$HERE/ca.cnf" -revoke "$CRT" 2>&1 | sed 's/^/  /'
openssl ca -config "$HERE/ca.cnf" -gencrl -out "$PKI_DIR/crl.pem" 2>/dev/null

echo
echo "== 已吊销 $NAME，CRL 已更新 =="
openssl crl -in "$PKI_DIR/crl.pem" -noout -lastupdate -nextupdate
echo
echo "记得 ./deploy.sh && docker exec openresty nginx -s reload"
