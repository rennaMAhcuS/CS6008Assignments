$TTL 3600
@   IN  SOA tld-ns.com. admin.tld-ns.com. (
            1 3600 900 604800 3600 )

@               IN  NS  tld-ns.com.
tld-ns.com.     IN  A   172.16.3.20

example.com.                IN  NS  domain-ns.example.com.
domain-ns.example.com.      IN  A   172.16.3.30
example.com.		IN DS 8976 13 2 B717CF443709731ED7CF8C01F6D773184337829CEE434E5696886F1E 58E27842
