## Generating signatures
To generate RRSIGs, KSKs, ZSKs:
```sh
# from authoritative/domain/
dnssec-keygen -a ECDSAP256SHA256 -n ZONE example.com
dnssec-keygen -a ECDSAP256SHA256 -f KSK -n ZONE example.com
dnssec-signzone -S -o example.com db.example.com

# Main files created:
# dsset-example.com. : DS record, containing KSK hash, this should be copied in
parent's db.* file
# db.example.com.signed : Contains all records of the zone along with their
RRSIGs

# from authoritative/tld/, children's DS record added in it's db
cat ../domain/dsset-example.com. >> db.com   
dnssec-keygen -a ECDSAP256SHA256 -n ZONE com       
dnssec-keygen -a ECDSAP256SHA256 -f KSK -n ZONE com
dnssec-signzone -S -o com db.com                   

# from authoritative/root, children (com)'s DS record added again.
cat ../tld/dsset-com. >> db.root
dnssec-keygen -a ECDSAP256SHA256 -n ZONE .
dnssec-keygen -a ECDSAP256SHA256 -f KSK -n ZONE .
dnssec-signzone -S -o . db.root                  

```

I've added a script that does this using the docker images, at
`scripts/sign_zones.sh`. 
And each named.conf should have `db.*.signed`, instead of plain `db.*`

## Answer to questions
* On the forged response, the resolver returns SERVFAIL and the client's fetch
  fails. This is unlike Phase 2, where the forged answer was accepted and the
  client got the rogue page.
* this is because the resolver now validates the answer's RRSIG against the
  DNSKEY, chained via DS up to our root KSK trust anchor. The attacker rewrote
  the A record but can't produce a matching RRSIG (no private key), so the
  signature check fails and the resolver refuses the answer.
* An attacker on path can read the DNS requests, responses fully as they're in
  plaintext. It's just that they can't tamper. It provides integrity, not
  confidentiality
* There's no private key in the repo.
* We're using ECDSAP256SHA256 (algorithm 13) for signing.
  * Pros: small keys and signatures, so DNS responses stay small (less
    fragmentation/truncation and less amplification), and signing/verifying
    is fast.
  * Cons: it's newer than RSA, so a few very old validators might not know
    algorithm 13 and would treat the zone as unsigned rather than reject it.
  * RSASHA256 is the main alternative: supported everywhere, but much larger
    keys and signatures mean bigger responses.
