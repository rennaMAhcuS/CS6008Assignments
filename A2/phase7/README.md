# Phase 7 - Encrypting the Last Mile (DoT)

Reuses the Phase 6 deployment and adds an encrypted, authenticated client to
resolver link with DoT (DNS over TLS, TCP 853).

* `scripts/make_certs.sh` makes a private CA (`certs/ca.crt`) and issues the
  resolver a cert with SAN `DNS:resolver.cs6008.local` (no IP SAN). It also
  makes a self-signed `rogue` cert for the impersonation attack.
* The resolver serves DoT on 853 with that cert (`resolver/named.conf`, the
  `tls dot` block and `listen-on port 853 tls dot`), and still validates DNSSEC
  upstream.
* The client reaches the resolver by name only, `resolver.cs6008.local` via
  compose `extra_hosts` to `172.16.2.10`, and trusts the private CA
  (`/etc/ssl/ca.crt`), so it validates the cert against the hostname.

Two client profiles, modelled with `dig`:
* refuse-cleartext (strict DoT): `dig +tls +tls-ca=/etc/ssl/ca.crt
  +tls-hostname=resolver.cs6008.local @resolver.cs6008.local`, no fallback.
* permit-cleartext (opportunistic): the same, but on failure falls back to
  plain `dig @resolver.cs6008.local`.

## Deploy

```sh
scripts/sign_zones.sh                         # signed hierarchy + anchor
docker run --rm -v "$PWD:/w" -w /w dnssec-phase7 sh scripts/make_certs.sh
docker compose up -d --build
```

Generate certs BEFORE `up` (compose mounts them; otherwise Docker makes the
mount points as empty dirs).

## Verify

```sh
docker compose exec client dig +tls +tls-ca=/etc/ssl/ca.crt \
  +tls-hostname=resolver.cs6008.local @resolver.cs6008.local example.com
# 172.16.1.20, ad flag, cert validates cleanly
docker compose exec edge-router tcpdump -ni any 'tcp port 853 or udp port 53'
# client traffic is all TCP 853, no cleartext port 53
```

## Attacks (three attempts, two clients)

```sh
# (ii) rogue cert: run a rogue DoT server on the attacker
docker compose exec attacker named -c /rogue/named.conf &
docker compose exec client dig +tls +tls-ca=/etc/ssl/ca.crt \
  +tls-hostname=resolver.cs6008.local @172.16.1.100 example.com    # rejected
docker compose exec client dig +tls @172.16.1.100 example.com      # no check: rogue

# (iii) deny transport: attacker relays+forges UDP 53 but drops TCP 853
docker compose exec edge-router ip route add 172.16.1.10/32 via 172.16.1.100
docker compose exec attacker /usr/local/bin/spoof forge 172.16.1.10 &
# strict DoT times out; permit falls back to plain and gets 172.16.1.30
```

Evidence in `captures/`: `verify-dot.txt`, `attack-ii-rogue-cert.txt`,
`attack-iii-deny.txt`.

## Answer to questions

* Does each attempt land on the rogue page?

  | attempt                     | refuse-cleartext | permit-cleartext |
  |-----------------------------|------------------|------------------|
  | (i) alter answer in transit | no               | no               |
  | (ii) rogue certificate      | no               | yes              |
  | (iii) deny the transport    | no               | yes              |

* (i) alter in transit fails for both:
    - TLS gives integrity, so the answer cannot be changed in flight
    - tampering just breaks the record, and the real `172.16.1.20` gets through
* (ii) and (iii), refuse-cleartext client (fails both):
    - a rogue cert fails CA and hostname validation ("self-signed certificate")
    - a blocked transport leaves it with no answer at all
* (ii) and (iii), permit-cleartext client (lands both):
    - it validates the cert too, but when TLS fails it falls back to plain DNS
    - on that cleartext link the on-path attacker forges the reply to
      `172.16.1.30`
* So the weakness is never the crypto, it is the cleartext fallback.
* DoT vs DoH:
    - we deployed DoT (TCP 853)
    - drawback: a dedicated port is easy to spot and block (attempt iii)
    - DoH hides inside normal HTTPS on 443, so it is far harder to single out
      and block, at the cost of more complexity and weaker operator visibility
* What an encrypted, authenticated last mile still does not protect:
    - anything once an opportunistic client falls back to cleartext
    - metadata an on-path observer still sees (that you queried, when, how much)
    - a malicious resolver itself; TLS authenticates the channel, not the
      honesty of the answer, only client-side DNSSEC validation catches that
    - everything downstream of the resolver
