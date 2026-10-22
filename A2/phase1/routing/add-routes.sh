#!/usr/bin/env bash
# Phase 1 static routes (NO NAT).
# Every node reaches an off-subnet network through the router on its own segment.
# The two routers forward in-kernel (ip_forward=1) and need no extra routes,
# because no single packet ever crosses BOTH routers (the resolver is the hinge).
set -euo pipefail
cd "$(dirname "$0")/.."        # run from phase1/ (where docker-compose.yml lives)

route() { docker compose exec -T "$@"; }

# client -> resolver subnet, via edge-router
route client   ip route add 172.16.2.0/24 via 172.16.1.2

# resolver -> auth subnet (to query the NSes) and client subnet (to answer back)
route resolver ip route add 172.16.3.0/24 via 172.16.2.3
route resolver ip route add 172.16.1.0/24 via 172.16.2.2

# each nameserver -> resolver subnet (to reply to the resolver), via core-router
for ns in root-ns tld-ns domain-ns; do
  route "$ns"  ip route add 172.16.2.0/24 via 172.16.3.3
done

echo "Static routes installed."
