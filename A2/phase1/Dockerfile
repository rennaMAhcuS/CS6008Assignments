FROM debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    bind9 \
    bind9-dnsutils \
    iputils-ping \
    tcpdump \
    iproute2 curl python3 \
  && rm -rf /var/lib/apt/lists/*

### REF ###
# bind9 - `named` daemon (+ named-checkconf / named-checkzone / rndc)
# bind9-dnsutils - dig, delv, nslookup
# tcpdump - packet capture on core-router
# iputils-ping - connectivity debugging
