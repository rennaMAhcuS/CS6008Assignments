```Dockerfile
### REF ###
# bind9 - `named` daemon (+ named-checkconf / named-checkzone / rndc)
# bind9-dnsutils - dig, delv, nslookup
# tcpdump - packet capture on core-router
# iputils-ping - connectivity debugging
```

Docker Desktop's VM runs bridged frames through host iptables and DROPS our
no-NAT routed packets as their source IP is "foreign" to the bridge they cross
(e.g. the client's 172.16.1.10 arriving on the resolver subnet). It must be 0.

```sh
docker run --rm --privileged --network host dnssec-phase1 sh -c 'echo 0 > /proc/sys/net/bridge/bridge-nf-call-iptables'

# For Linux - containers are directly created from namespaces:
sudo sysctl -w net.bridge.bridge-nf-call-iptables=0
```
