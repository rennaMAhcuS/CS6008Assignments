# Phase 6 - Last-Mile Response Forgery

Reuses the Phase 3 signed, validating deployment, upstream untouched. The
attacker moves to `172.16.1.100` on the client subnet. The resolver still
validates DNSSEC, but the resolver to client link carries no proof of it, so we
forge the reply there.

The diversion is now on the `edge-router`: `ip route add 172.16.1.10/32 via
172.16.1.100` sends the client-bound replies through the attacker. No ARP
spoofing, and the client config is untouched. The attacker runs the Phase 2
interceptor in forge mode, aimed at the client (`spoof forge 172.16.1.10`; the
victim IP is `argv[2]`, see `attacker/spoof.c` `main()`).

## Deploy

```sh
scripts/sign_zones.sh
docker compose up -d --build
```

## Verify / attack

```sh
# Client A: ordinary stub (OS resolver / curl)
docker compose exec client dig example.com          # 172.16.1.30, ad flag
docker compose exec client curl http://example.com  # rogue page

# Client B: locally validating, holds the root key as its own anchor
# (writes the root KSK to /tmp/anchor, then delv validates for itself)
docker compose exec client delv -a /tmp/anchor +root=. example.com
```

Evidence in `captures/`: `clientA-stub.txt`, `clientB-validating.txt`,
`phase6-lastmile.pcap`.

## Answer to questions

* Client A (stub) lands on the rogue page:
    - `example.com` resolves to `172.16.1.30`, curl returns the defacement
* Client B (validating) refuses it:
    - delv reports `RRSIG failed to verify`, resolution fails
    - we rewrote the A but left its RRSIG, so the signature no longer matches
* Why DNSSEC does not stop this:
    - validation and trust happen in different places
    - the resolver is where signatures are checked, the stub is where the
      answer is trusted
    - between them runs plain, unsigned DNS, and the stub trusts whatever looks
      like it came from its resolver
    - we forge on that link, after validation, so there is no signature left to
      check and the stub does not look for one
* The `ad` (authenticated-data) flag:
    - it is what tells a stub its answer was validated
    - it is just a header bit, not a signature, so an on-path attacker can set
      or keep it at will
    - our forged reply still carries `ad`, giving a false sense of security
* What Client B does differently:
    - it does not trust the bit; it fetches the DNSSEC records and verifies the
      RRSIG itself against its own root anchor
    - a rewritten A with a stale signature fails, so the forgery is caught
    - the real fix is to authenticate the last mile itself (Phase 7)
