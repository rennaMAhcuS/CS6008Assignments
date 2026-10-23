FROM debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    bind9 \
    bind9-dnsutils \
    iputils-ping \
    tcpdump \
    iproute2 curl python3 \
  && rm -rf /var/lib/apt/lists/*

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libpcap-dev openssl \
  && rm -rf /var/lib/apt/lists/*
