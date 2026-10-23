#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
AUTH="authoritative"
ALG="ECDSAP256SHA256"

# MODE: nsec (default, walkable) or nsec3 (hashed denial, not walkable).
MODE="${1:-nsec}"
DOMAIN_OPT=""
[ "$MODE" = nsec3 ] && DOMAIN_OPT="-3 DEADBEEF"

sign_zone() {
    (
        cd "$AUTH/$1"
        rm -f K"$2"* "$3.signed" "dsset-$2." "$3.jnl"
        dnssec-keygen -a "$ALG" -n ZONE "$2" >/dev/null
        dnssec-keygen -a "$ALG" -f KSK -n ZONE "$2" >/dev/null
        dnssec-signzone ${4:-} -S -o "$2" "$3" >/dev/null
    )
    echo "signed $2"
}

put_ds() {
    grep -v '[[:space:]]DS[[:space:]]' "$1" > "$1.tmp"
    cat "$2" >> "$1.tmp"
    mv "$1.tmp" "$1"
}

sign_zone domain example.com db.example.com "$DOMAIN_OPT"

put_ds "$AUTH/tld/db.com" "$AUTH/domain/dsset-example.com."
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
