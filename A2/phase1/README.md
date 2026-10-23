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

```sh
docker compose up -d --build && docker run --rm --privileged --network host dnssec-phase1 sh -c 'echo 0 > /proc/sys/net/bridge/bridge-nf-call-iptables'
```

## PCAP

```sh
❯ docker exec phase1-core-router-1 tcpdump -nv -i any -c 20 'port 53'
tcpdump: WARNING: any: That device doesn't support promiscuous mode
(Promiscuous mode not supported on the "any" device)
tcpdump: listening on any, link-type LINUX_SLL2 (Linux cooked v2), snapshot length 262144 bytes
20 packets captured
40 packets received by filter
0 packets dropped by kernel
08:58:25.124176 eth1  In  IP (tos 0x0, ttl 64, id 39943, offset 0, flags [none], proto UDP (17), length 68)
    172.16.2.10.59849 > 172.16.3.10.53: 8244 [1au] NS? . (40)
08:58:25.124216 eth0  Out IP (tos 0x0, ttl 63, id 39943, offset 0, flags [none], proto UDP (17), length 68)
    172.16.2.10.59849 > 172.16.3.10.53: 8244 [1au] NS? . (40)
08:58:25.124257 eth1  In  IP (tos 0x0, ttl 64, id 49228, offset 0, flags [none], proto UDP (17), length 72)
    172.16.2.10.52185 > 172.16.3.10.53: 12704% [1au] NS? com. (44)
08:58:25.124260 eth0  Out IP (tos 0x0, ttl 63, id 49228, offset 0, flags [none], proto UDP (17), length 72)
    172.16.2.10.52185 > 172.16.3.10.53: 12704% [1au] NS? com. (44)
08:58:25.124933 eth0  In  IP (tos 0x0, ttl 64, id 7321, offset 0, flags [none], proto UDP (17), length 104)
    172.16.3.10.53 > 172.16.2.10.59849: 8244*- 1/0/1 . NS root-ns. (76)
08:58:25.124937 eth1  Out IP (tos 0x0, ttl 63, id 7321, offset 0, flags [none], proto UDP (17), length 104)
    172.16.3.10.53 > 172.16.2.10.59849: 8244*- 1/0/1 . NS root-ns. (76)
08:58:25.125078 eth0  In  IP (tos 0x0, ttl 64, id 7322, offset 0, flags [none], proto UDP (17), length 125)
    172.16.3.10.53 > 172.16.2.10.52185: 12704- 0/1/2 (97)
08:58:25.125081 eth1  Out IP (tos 0x0, ttl 63, id 7322, offset 0, flags [none], proto UDP (17), length 125)
    172.16.3.10.53 > 172.16.2.10.52185: 12704- 0/1/2 (97)
08:58:25.125202 eth1  In  IP (tos 0x0, ttl 64, id 53087, offset 0, flags [none], proto UDP (17), length 95)
    172.16.2.10.55064 > 172.16.3.10.53: 3510% [1au] AAAA? tld-ns.com. (67)
08:58:25.125206 eth0  Out IP (tos 0x0, ttl 63, id 53087, offset 0, flags [none], proto UDP (17), length 95)
    172.16.2.10.55064 > 172.16.3.10.53: 3510% [1au] AAAA? tld-ns.com. (67)
08:58:25.125236 eth1  In  IP (tos 0x0, ttl 64, id 41379, offset 0, flags [none], proto UDP (17), length 80)
    172.16.2.10.50566 > 172.16.3.20.53: 19988% [1au] NS? example.com. (52)
08:58:25.125254 eth0  Out IP (tos 0x0, ttl 63, id 41379, offset 0, flags [none], proto UDP (17), length 80)
    172.16.2.10.50566 > 172.16.3.20.53: 19988% [1au] NS? example.com. (52)
08:58:25.125314 eth1  In  IP (tos 0x0, ttl 64, id 64401, offset 0, flags [none], proto UDP (17), length 84)
    172.16.2.10.45669 > 172.16.3.10.53: 38149 [1au] NS? . (56)
08:58:25.125317 eth0  Out IP (tos 0x0, ttl 63, id 64401, offset 0, flags [none], proto UDP (17), length 84)
    172.16.2.10.45669 > 172.16.3.10.53: 38149 [1au] NS? . (56)
08:58:25.126046 eth0  In  IP (tos 0x0, ttl 64, id 48901, offset 0, flags [none], proto UDP (17), length 136)
    172.16.3.20.53 > 172.16.2.10.50566: 19988- 0/1/2 (108)
08:58:25.126059 eth1  Out IP (tos 0x0, ttl 63, id 48901, offset 0, flags [none], proto UDP (17), length 136)
    172.16.3.20.53 > 172.16.2.10.50566: 19988- 0/1/2 (108)
08:58:25.126304 eth1  In  IP (tos 0x0, ttl 64, id 34836, offset 0, flags [none], proto UDP (17), length 84)
    172.16.2.10.38843 > 172.16.3.30.53: 50057% [1au] A? www.example.com. (56)
08:58:25.126326 eth0  Out IP (tos 0x0, ttl 63, id 34836, offset 0, flags [none], proto UDP (17), length 84)
    172.16.2.10.38843 > 172.16.3.30.53: 50057% [1au] A? www.example.com. (56)
08:58:25.126343 eth0  In  IP (tos 0x0, ttl 64, id 7323, offset 0, flags [none], proto UDP (17), length 125)
    172.16.3.10.53 > 172.16.2.10.55064: 3510- 0/1/2 (97)
08:58:25.126348 eth1  Out IP (tos 0x0, ttl 63, id 7323, offset 0, flags [none], proto UDP (17), length 125)
    172.16.3.10.53 > 172.16.2.10.55064: 3510- 0/1/2 (97)
```

for

```sh
❯ docker exec -it phase1-client-1 bash
root@e502200d4456:/# dig www.example.com

; <<>> DiG 9.20.30-1~deb13u1-Debian <<>> www.example.com
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2248
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: ac8d1ab9f881d02b010000006adb21b14af9a601d6b2aa6b (good)
;; QUESTION SECTION:
;www.example.com.		IN	A

;; ANSWER SECTION:
www.example.com.	3600	IN	A	172.16.1.20

;; Query time: 5 msec
;; SERVER: 172.16.2.10#53(172.16.2.10) (UDP)
;; WHEN: Fri Oct 23 08:58:25 UTC 2026
;; MSG SIZE  rcvd: 88

root@e502200d4456:/#
exit
```

The pcap file is generated by:

```sh
docker exec phase1-core-router-1 timeout 6 tcpdump -i any -w - 'udp port 53' > media/phase1-referral.pcap
```

## Answer to questions

* Resolution and fetch (from `client`):
    - `dig www.example.com` returns `172.16.1.20` (see the dig log above)
    - `curl http://example.com` returns the real page
* Isolation check:
    - `dig @172.16.3.10 www.example.com` from `client` gets no answer, it
      times out
    - the authoritative subnet is not directly reachable; only the two routers
      bridge the subnets
* Root to TLD to Domain referral (from the pcap above):
    - resolver to root (`172.16.3.10`): `NS? .` and `NS? com.`; root answers
      `. NS root-ns.` and a referral for `com` (`0/1/2`, the com NS plus glue)
    - resolver to tld (`172.16.3.20`): `NS? example.com`; tld answers a referral
      for `example.com` (`0/1/2`, the example.com NS plus glue)
    - resolver to domain (`172.16.3.30`): `A? www.example.com`; domain answers
      `A 172.16.1.20`
    - on the wire every message is plaintext: the full query names, the
      transaction IDs and source ports, and the answers are all visible
* How the resolver's query reaches root-ns:
    - the resolver has a static route `172.16.3.0/24 via 172.16.2.3` (`ip route`)
    - so a query to `172.16.3.10` is sent to the `core-router` (`172.16.2.3`),
      which forwards it into the authoritative subnet, with no NAT
* What a node on the resolver's path could do:
    - it sees everything: the names looked up, the transaction IDs, the answers
    - nothing is authenticated or encrypted, so it can read every query and
      forge or modify any response
    - that is exactly the cache-poisoning attack mounted in Phase 2
