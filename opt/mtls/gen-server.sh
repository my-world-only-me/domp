#!/usr/bin/env bash
# 签发服务端证书（带 SAN）
#
#   ./gen-server.sh mtls.example.com
#   ./gen-server.sh mtls.example.com IP:192.0.2.10
#   ./gen-server.sh mtls.example.com "DNS:www.mtls.example.com" "IP:198.51.100.7"
#
# 产出：pki/certs/<域名>.crt / .key
set -Eeuo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PKI_DIR=${PKI_DIR:-$HERE/pki}
DAYS=${DAYS:-397}          # 公网证书惯例不超过 398 天
export PKI_DIR

FQDN=${1:?用法: gen-server.sh <域名> [额外 SAN，如 IP:192.0.2.10]}
shift || true

[[ -f $PKI_DIR/ca.key ]] || { echo "找不到 CA，先跑 ./gen-ca.sh" >&2; exit 1; }

SAN="DNS:$FQDN"
for extra in "$@"; do
    SAN="$SAN,$extra"
done

mkdir -p "$PKI_DIR/certs" "$PKI_DIR/csr"

openssl genrsa -out "$PKI_DIR/certs/$FQDN.key" 2048
openssl req -new -sha256 -key "$PKI_DIR/certs/$FQDN.key" \
    -config "$HERE/ca.cnf" -subj "/CN=$FQDN/O=domp" \
    -out "$PKI_DIR/csr/$FQDN.csr"

EXT=$(mktemp)
trap 'rm -f "$EXT"' EXIT
cat > "$EXT" <<EOF
[v3_ext]
basicConstraints       = critical,CA:FALSE
keyUsage               = critical,digitalSignature,keyEncipherment
extendedKeyUsage       = serverAuth
subjectAltName         = $SAN
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
EOF

openssl ca -batch -config "$HERE/ca.cnf" \
    -extfile "$EXT" -extensions v3_ext -days "$DAYS" \
    -in "$PKI_DIR/csr/$FQDN.csr" -out "$PKI_DIR/certs/$FQDN.crt" 2>&1 | sed 's/^/  /'

chmod 600 "$PKI_DIR/certs/$FQDN.key"

echo
openssl x509 -in "$PKI_DIR/certs/$FQDN.crt" -noout -subject -issuer -dates -ext subjectAltName
echo
echo "部署：cp pki/certs/$FQDN.crt pki/certs/$FQDN.key etc/nginx/cert/"
