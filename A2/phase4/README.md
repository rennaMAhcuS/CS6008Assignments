# Phase 4 - Signature Stripping & Downgrade

Reuses the Phase 3 signed hierarchy and validating resolver, unchanged. The
interceptor gets a `strip` mode: for `example.com` it drops the DNSSEC records
from the answer and injects a forged `A` pointing at `rogue-web`
(`172.16.1.30`). See `attacker/spoof.c`, `strip_example()` - it keeps only the
first `A`, forges it, and truncates the message (so the `RRSIG`/`DNSKEY`/`OPT`
are gone), then fixes the IP + UDP checksums and lengths.

`match_target()` only matches name `example.com` with qtype `A`, so every other
name (e.g. `www.example.com`) relays untouched and still validates.

## Deploy / run

```sh
# Run A: full signed chain (com publishes example.com's DS)
scripts/sign_zones.sh
docker compose up -d --build

# Run B: example.com stays signed, but com publishes NO DS for it
scripts/sign_zones.sh nods
docker compose up -d --force-recreate
```

The attacker runs in strip mode (`spoof strip`, set in the compose command).
Flush the resolver between tries with `docker compose restart resolver`.

## Verify / attack

```sh
# Run A -> SERVFAIL (downgrade fails)
docker compose exec client dig example.com
# www still validates (ad flag), proving non-target names are untouched
docker compose exec client dig +dnssec www.example.com

# Run B -> 172.16.1.30, NOERROR but no ad flag (downgrade works)
docker compose exec client dig example.com
docker compose exec client curl http://example.com
```

Captures in `captures/`: `phase4-runA-withds.pcap`, `phase4-runB-nods.pcap`.

## Answer to questions

* Run A: stripping the signatures (and even the DS on the wire) does not work.
  The resolver returns SERVFAIL and the client gets nothing. The attacker
  cannot make the zone look unsigned because the DS for `example.com` lives in
  the `com` zone and is itself signed, chaining up to the root anchor. Once the
  resolver has seen that signed DS, it has proof `example.com` is secure, so a
  missing RRSIG looks like an attack, not an unsigned zone. The DS can also
  always be re-fetched and verified, so stripping it on the wire just looks
  broken.
* Run B: the single change is that `com` publishes no DS for `example.com` (the
  operator signed the child but never gave the DS to the parent). Now the
  resolver has no signed proof that `example.com` is secure, so it treats it as
  unsigned (insecure delegation), ignores the signatures, and accepts the
  forged `A`. The client gets `172.16.1.30`.
* Downgrade resistance comes entirely from the signed DS in the parent - the
  authenticated delegation. The exact operator mistake that forfeits it: signing
  a child zone but failing to publish its DS in the parent, which leaves no
  secure link into the child and lets a validating resolver be fooled into
  treating it as unsigned.
