$TTL 3600
@   IN  SOA tld-ns.com. admin.tld-ns.com. (
            1 3600 900 604800 3600 )

@               IN  NS  tld-ns.com.
tld-ns.com.     IN  A   172.16.3.20

example.com.                IN  NS  domain-ns.example.com.
domain-ns.example.com.      IN  A   172.16.3.30
example.com.		IN DS 53301 13 2 6C9143A8A9FF27D591278868C6390807BFFBE7C8AF758ED3A729A6A5 02AE788B
