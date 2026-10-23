#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
AUTH="authoritative"
ALG="ECDSAP256SHA256"

sign_zone() {
    (
        cd "$AUTH/$1"
        rm -f K"$2"* "$3.signed" "dsset-$2." "$3.jnl"
        dnssec-keygen -a "$ALG" -n ZONE "$2" >/dev/null
        dnssec-keygen -a "$ALG" -f KSK -n ZONE "$2" >/dev/null
        dnssec-signzone -S -o "$2" "$3" >/dev/null
    )
    echo "signed $2"
}

put_ds() {
    grep -v '[[:space:]]DS[[:space:]]' "$1" > "$1.tmp"
    cat "$2" >> "$1.tmp"
    mv "$1.tmp" "$1"
}

sign_zone domain example.com db.example.com

put_ds "$AUTH/tld/db.com" "$AUTH/domain/dsset-example.com."
sign_zone tld com db.com

put_ds "$AUTH/root/db.root" "$AUTH/tld/dsset-com."
sign_zone root . db.root

echo
echo "Root KSK:"
grep -h 'DNSKEY 257' "$AUTH"/root/K.*.key
