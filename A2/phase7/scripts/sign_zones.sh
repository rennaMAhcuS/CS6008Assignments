#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
AUTH="authoritative"
ALG="ECDSAP256SHA256"

# "nods" leaves example.com signed but publishes no DS for it in com (Run B).
MODE="${1:-withds}"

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

strip_ds() {
    grep -v '[[:space:]]DS[[:space:]]' "$1" > "$1.tmp"
    mv "$1.tmp" "$1"
}

put_ds() {
    strip_ds "$1"
    cat "$2" >> "$1"
}

sign_zone domain example.com db.example.com

if [ "$MODE" = nods ]; then
    strip_ds "$AUTH/tld/db.com"
else
    put_ds "$AUTH/tld/db.com" "$AUTH/domain/dsset-example.com."
fi
sign_zone tld com db.com

put_ds "$AUTH/root/db.root" "$AUTH/tld/dsset-com."
sign_zone root . db.root

KSK=$(grep -h 'DNSKEY 257' "$AUTH"/root/K.*.key | head -1 \
    | sed -E 's/.*DNSKEY 257 3 13 //; s/[[:space:]]+$//')
CONF="resolver/named.conf"
sed -i '/trust-anchors {/,/};/d' "$CONF"
cat >> "$CONF" <<EOF

trust-anchors {
    "." static-key 257 3 13 "$KSK";
};
EOF
echo "wrote root KSK anchor to $CONF"
