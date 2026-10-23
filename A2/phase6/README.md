# Phase 6 - Last-Mile Response Forgery

Reuses the Phase 3 signed, validating deployment, upstream untouched. The
attacker is relocated to `172.16.1.100` on the client subnet. The resolver
still validates DNSSEC, but the resolver -> client link carries no proof of it,
so we forge the reply there.

The diversion is now on the `edge-router`: `ip route add 172.16.1.10/32 via
172.16.1.100` sends the client-bound replies through the attacker. No ARP
spoofing; the client config is untouched. The attacker runs the same
interceptor as Phase 2 in forge mode, targeting the client
(`spoof forge 172.16.1.10` - the victim IP is `argv[2]`, see `attacker/spoof.c`
`main()`).

## Deploy / run

```sh
scripts/sign_zones.sh
docker compose up -d --build
```

## Verify / attack

```sh
# Client A - ordinary stub (OS resolver / curl)
docker compose exec client dig example.com          # -> 172.16.1.30, ad flag
docker compose exec client curl http://example.com  # -> rogue page

# Client B - locally validating, holds the root key as its own anchor
# (writes the root KSK to /tmp/anchor, then delv validates for itself)
docker compose exec client delv -a /tmp/anchor +root=. example.com
```

Evidence in `captures/`: `clientA-stub.txt`, `clientB-validating.txt`,
`phase6-lastmile.pcap`.

## Answer to questions

* Client A (stub) lands on the rogue page: `example.com` resolves to
  `172.16.1.30` and curl returns the defacement. Client B (validating) refuses
  it: delv reports `RRSIG failed to verify` / `resolution failed`, because we
  rewrote the A but left its RRSIG, so the signature no longer matches.
* DNSSEC validates upstream but does not stop this because validation and trust
  happen in different places. The resolver is where the signatures are checked;
  the stub is where the answer is trusted. Between them runs plain, unsigned
  DNS, and the stub trusts whatever appears to come from its resolver. We forge
  exactly on that link, after validation has already happened, so there is no
  signature left for anyone to check - the stub has none and does not look.
* The `ad` (authenticated-data) flag is what tells a stub its answer was
  validated. It is just a bit in the header, not a signature, so an on-path
  attacker can set or keep it at will - our forged reply still carries `ad`,
  giving a false sense of security. Client B does not rely on that bit: it asks
  for the DNSSEC records and verifies the RRSIG itself against its own root
  anchor, so a rewritten A with a stale signature fails and the forgery is
  caught. The fix is to authenticate the last mile itself (Phase 7).
