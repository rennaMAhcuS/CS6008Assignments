- Reused Phase 3 hierarchy and resolver, unchanged.
- Attacker (`attacker/spoof.c`) has a `strip` mode, which drops DNSSEC records
  for `example.com` and injects a forged `A` pointing to `rogue-web`.
- `strip_example()` does this, it keeps only the first `A`, forges it, and
  truncates the message (so the `RRSIG`/`DNSKEY` are gone), then fixes the IP,
  UDP checksums and lengths.
- `match_target()` only matches name `example.com` with type `A`, so every
  other name (e.g. `www.example.com`) goes untouched and still validates.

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
Flush the resolver cache between tries with `docker compose exec resolver
rndc flush` (do NOT restart the container - in this rootless setup a restart
regenerates the resolver's MAC, which the attacker learned at startup, so the
relay breaks).

## Verify / attack

```sh
# Run A, gives SERVFAIL
docker compose exec client dig example.com
# www still validates (ad flag), proving non-target names are untouched
docker compose exec client dig +dnssec www.example.com

# Run B -> 172.16.1.30, NOERROR but no ad flag (downgrade works)
docker compose exec client dig example.com
docker compose exec client curl http://example.com
```

Captures in `captures/`: `phase4-runA-withds.pcap`, `phase4-runB-nods.pcap`.

## Answer to questions

* Run A: stripping signatures (even DS on the wire) doesn't work
    - Because `com` zone sends DS record for `example.com`, which is fully
      trusted until root. This is the proof that `example.com` should use
      DNSSEC.
    - A missing RRSIG violates that, hence the resolver returns SERVFAIL and A
      record
    - Stripping the DS from one reply does nothing: the resolver just fetches
      it again from com, where it's still signed.

* Run B: the single change is that `com` doesn't publish DS record for
  `example.com` (operator signed child but didn't give DS to parent).
    - now resolver has no proof that `example.com` is secure, so it treats it
      as unsigned (insecure delegation), ignores the signatures, and accepts
      the forged `A`.
* Downgrade resistance comes entirely from the signed DS in the parent. The
  operator mistake that forfeits it is signing the child zone but never
  publishing its DS in the parent. With no secure link into the child, a
  resolver treats it as unsigned.
