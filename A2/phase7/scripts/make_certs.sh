#!/bin/sh
# Private CA + resolver cert (SAN = resolver.cs6008.local, no IP SAN), plus a
# rogue self-signed cert used by the impersonation attack.
set -eu

cd "$(dirname "$0")/.."
OUT="certs"
NAME="resolver.cs6008.local"
mkdir -p "$OUT"
cd "$OUT"

# 1. private CA
openssl genrsa -out ca.key 2048 2>/dev/null
openssl req -x509 -new -key ca.key -sha256 -days 3650 \
    -subj "/CN=CS6008 Private CA" -out ca.crt 2>/dev/null

# 2. resolver key + CSR + cert signed by our CA, SAN = the hostname only
openssl genrsa -out resolver.key 2048 2>/dev/null
openssl req -new -key resolver.key -subj "/CN=$NAME" -out resolver.csr 2>/dev/null
openssl x509 -req -in resolver.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 825 -sha256 -extfile /dev/stdin -out resolver.crt 2>/dev/null <<EOF
subjectAltName = DNS:$NAME
EOF

# 3. rogue cert for the same name, self-signed (NOT from our CA)
openssl genrsa -out rogue.key 2048 2>/dev/null
openssl req -x509 -new -key rogue.key -sha256 -days 825 -subj "/CN=$NAME" \
    -addext "subjectAltName = DNS:$NAME" -out rogue.crt 2>/dev/null

echo "wrote ca.crt, resolver.crt/key, rogue.crt/key to $OUT/"
