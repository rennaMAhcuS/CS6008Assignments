#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
OUT="certs"
NAME="resolver.cs6008.local"
mkdir -p "$OUT"
cd "$OUT"

openssl genrsa -out ca.key 2048 2>/dev/null
openssl req -x509 -new -key ca.key -sha256 -days 3650 \
    -subj "/CN=CS6008 Private CA" -out ca.crt 2>/dev/null

openssl genrsa -out resolver.key 2048 2>/dev/null
openssl req -new -key resolver.key -subj "/CN=$NAME" -out resolver.csr 2>/dev/null
openssl x509 -req -in resolver.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 825 -sha256 -extfile /dev/stdin -out resolver.crt 2>/dev/null <<EOF
subjectAltName = DNS:$NAME
EOF

openssl genrsa -out rogue.key 2048 2>/dev/null
openssl req -x509 -new -key rogue.key -sha256 -days 825 -subj "/CN=$NAME" \
    -addext "subjectAltName = DNS:$NAME" -out rogue.crt 2>/dev/null

echo "wrote ca.crt, resolver.crt/key, rogue.crt/key to $OUT/"
