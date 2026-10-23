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
`scripts/sign_zones.sh`. After running these, make sure to update
`resolver/named.conf` with the root's KSK, which can be found out via looking
at 257 DNSKEY record.

And each named.conf should have `db.*.signed`, instead of plain `db.*`

## Answer to questions

