#!/usr/bin/env bash
# 创建 domp 私有根 CA（只跑一次）
#
#   ./gen-ca.sh                     # 默认生成到 ./pki
#   PKI_DIR=/data/mtls ./gen-ca.sh
#   CN=example-root-ca DAYS=3650 ./gen-ca.sh
#
# 产出：
#   pki/ca.key   私钥，0600，务必离线备份，泄漏等于所有客户端证书失效
#   pki/ca.crt   根证书，放进 etc/nginx/cert/mtls/ca.crt
#   pki/crl.pem  吊销列表，放进 etc/nginx/cert/mtls/crl.pem
set -Eeuo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PKI_DIR=${PKI_DIR:-$HERE/pki}
CN=${CN:-domp-root-ca}
DAYS=${DAYS:-3650}
export PKI_DIR

if [[ -f $PKI_DIR/ca.key ]]; then
    echo "CA 已存在：$PKI_DIR/ca.key" >&2
    echo "要重建请先备份并删除 $PKI_DIR（重建会让所有已签发证书失效）" >&2
    exit 1
fi

mkdir -p "$PKI_DIR/newcerts"
touch "$PKI_DIR/index.txt"
[[ -f $PKI_DIR/serial ]]    || echo 1000 > "$PKI_DIR/serial"
[[ -f $PKI_DIR/crlnumber ]] || echo 1000 > "$PKI_DIR/crlnumber"

umask 077
openssl genrsa -out "$PKI_DIR/ca.key" 4096
openssl req -x509 -new -sha256 -key "$PKI_DIR/ca.key" -days "$DAYS" \
    -config "$HERE/ca.cnf" -extensions v3_ca \
    -subj "/CN=$CN/O=domp" -out "$PKI_DIR/ca.crt"
chmod 644 "$PKI_DIR/ca.crt"

openssl ca -config "$HERE/ca.cnf" -gencrl -out "$PKI_DIR/crl.pem" 2>/dev/null

echo "== CA 已创建 =="
openssl x509 -in "$PKI_DIR/ca.crt" -noout -subject -dates -fingerprint -sha256
echo
echo "下一步："
echo "  ./gen-server.sh <你的域名>"
echo "  ./gen-client.sh <用户名>"
echo "  ./deploy.sh                 # 把 ca.crt / crl.pem 复制到 nginx 证书目录"
