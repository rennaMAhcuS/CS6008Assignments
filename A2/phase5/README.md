# Phase 5 - Zone Walking

Reuses the Phase 3 signed, validating deployment. `example.com` has five
unadvertised internal names (`mail`, `dev`, `vpn`, `git`, `backup`), on top of
the apex, `www` and `domain-ns`. None of them are advertised anywhere.

The attacker runs a C/libpcap zone-walker, `attacker/walk.c`. It builds a
`<name> NSEC` query, injects it with `pcap_inject`, captures the reply, and
reads the NSEC `next` owner name from the answer. Following that chain from the
apex recovers every name. No AXFR, no wordlist.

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
(`172.16.3.30`) directly. The diversion and relay from Phases 2 to 4 are not
used here.

## Verify

```sh
# a name that does not exist still gets an authenticated denial
docker compose exec client dig +dnssec nope.example.com   # NXDOMAIN, ad flag
```

Evidence in `captures/`: `nsec-walk.txt` (recovered names),
`phase5-nsec-walk.pcap`.

## Answer to questions

* Recovered names, in NSEC order from the apex:
    - `example.com`, `backup.example.com`, `dev.example.com`,
      `domain-ns.example.com`, `git.example.com`, `mail.example.com`,
      `vpn.example.com`, `www.example.com`
* Steps that produced them:
    - query `example.com NSEC`, read the `next` field (`backup...`)
    - query that name's NSEC, read its `next`
    - repeat until `next` wraps back to the apex
    - one query per name, so 8 queries, within names+2
* NSEC made the walk possible:
    - authenticated denial is signed ahead of time, before anyone knows which
      name will be asked
    - so it cannot be about the queried name itself; it points at the real
      names on either side of the gap
    - an NSEC record says "between name X and the next name Y there is nothing",
      where X and Y are real owner names
    - chaining those gaps enumerates the whole zone
* Plain unsigned DNS does not leak this:
    - it answers a nonexistent name with a bare NXDOMAIN
    - that names no neighbour, so there is nothing to follow
* Closing it with NSEC3:
    - NSEC3 signs denial over the hashes of the names, not the names
    - the chain then reveals only hashes, so the walker recovers nothing
    - a nonexistent name still gets an authenticated denial (NXDOMAIN, ad flag)
    - trade-off: the hashes can still be dictionary or brute-force cracked
      offline, so NSEC3 raises the cost rather than fully hiding the names
