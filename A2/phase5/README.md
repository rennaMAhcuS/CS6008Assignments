# Phase 5 - Zone Walking

Reuses the Phase 3 signed, validating deployment. `example.com` has five
unadvertised internal names (`mail`, `dev`, `vpn`, `git`, `backup`) on top of
the apex, `www` and `domain-ns` - none advertised anywhere.

The attacker runs a C/libpcap zone-walker, `attacker/walk.c`. It crafts a
`<name> NSEC` query, injects it with `pcap_inject`, captures the reply, and
reads the NSEC `next` owner name out of the answer. Following that chain from
the apex recovers every name. No AXFR, no wordlist.

## Deploy / run

```sh
# NSEC (walkable)
scripts/sign_zones.sh
docker compose up -d --build
docker compose exec attacker walk example.com 172.16.3.30

# NSEC3 (walk blocked, denial still authenticated)
scripts/sign_zones.sh nsec3
docker compose up -d --force-recreate
docker compose exec attacker walk example.com 172.16.3.30
```

The attacker gets a route to the auth subnet and queries `domain-ns`
(`172.16.3.30`) directly. The diversion/relay from Phases 2-4 is removed here.

## Verify

```sh
# a name that does not exist still gets an authenticated denial
docker compose exec client dig +dnssec nope.example.com   # NXDOMAIN, ad flag
```

Evidence in `captures/`: `nsec-walk.txt` (recovered names),
`phase5-nsec-walk.pcap`.

## Answer to questions

* Recovered names, in NSEC order from the apex: `example.com`,
  `backup.example.com`, `dev.example.com`, `domain-ns.example.com`,
  `git.example.com`, `mail.example.com`, `vpn.example.com`, `www.example.com`.
  Steps: query `example.com NSEC`, read the `next` field (`backup...`), query
  that name's NSEC, read its `next`, and repeat until `next` wraps back to the
  apex. One query per name, so 8 queries here (within names+2).
* NSEC made the walk possible. Authenticated denial has to be signed ahead of
  time, before anyone knows which name will be asked, so it can't be about the
  queried name itself - it has to point at the real names on either side of the
  gap. An NSEC record literally says "between name X and the next existing name
  Y there is nothing", and X and Y are real owner names. Chaining those gaps
  enumerates the zone. Plain (unsigned) DNS doesn't leak this: it answers a
  nonexistent name with a bare NXDOMAIN that names no neighbour, so there's
  nothing to follow.
* Closing it: NSEC3 signs denial over the *hashes* of names instead of the
  names, so the chain reveals only hashes, not the hostnames - the walker
  recovers nothing. A nonexistent name still gets an authenticated denial
  (NXDOMAIN with the ad flag), proved by the NSEC3 records. Trade-off: the
  hashes can still be dictionary/brute-force cracked offline, so NSEC3 raises
  the cost rather than fully hiding the names.
