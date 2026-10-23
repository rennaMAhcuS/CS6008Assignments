$TTL 3600
@   IN  SOA tld-ns.com. admin.tld-ns.com. (
            1 3600 900 604800 3600 )

@               IN  NS  tld-ns.com.
tld-ns.com.     IN  A   172.16.3.20

example.com.                IN  NS  domain-ns.example.com.
domain-ns.example.com.      IN  A   172.16.3.30
example.com.		IN DS 37402 13 2 7FF76A39CA572C1E4D8B29768C317EF65FEBA18DA4151C64EB121D6B BEFE8E7A
