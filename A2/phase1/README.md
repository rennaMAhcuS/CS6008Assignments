# Phase 1 — Hierarchical DNS

A three-tier DNS hierarchy (root → com → example.com) across three isolated
subnets joined by two no-NAT routers. No attacker; this is the baseline.

## Build & run (from this `phase1/` directory)

```sh
docker compose up -d --build       # build the shared image, start all 8 containers
bash routing/add-routes.sh         # install the static routes (no NAT)
```

## Verify

```sh
# 1. Resolve + fetch the real site
docker compose exec client dig +short example.com        # -> 172.16.1.20
docker compose exec client curl -s http://example.com    # -> the legitimate page

# 2. Isolation: a direct query to root-ns from the client gets nowhere
#    (client has no route to the authoritative subnet)
docker compose exec client dig @172.16.3.10 example.com   # times out — no route

# 3. Capture one full resolution on core-router (root -> com -> example.com)
docker compose exec core-router tcpdump -ni any -c 20 port 53
#   ...and in another shell, from the client:
docker compose exec client dig example.com
```

## Teardown

```sh
docker compose down
```

## Layout

```
Dockerfile                     shared image (bind9 + tools)
docker-compose.yml             8 containers, 3 internal subnets
web/index.html                 the legitimate example.com page
resolver/   named.conf, db.root.hints       recursive resolver (DNSSEC off)
authoritative/root/   named.conf, db.root            root zone
authoritative/tld/    named.conf, db.com             com zone
authoritative/domain/ named.conf, db.example.com     example.com zone
routing/add-routes.sh          static routes installed after `up`
```
