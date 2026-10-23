$TTL 3600
@   IN  SOA tld-ns.com. admin.tld-ns.com. (
            1 3600 900 604800 3600 )

@               IN  NS  tld-ns.com.
tld-ns.com.     IN  A   172.16.3.20

example.com.                IN  NS  domain-ns.example.com.
domain-ns.example.com.      IN  A   172.16.3.30
example.com.		IN DS 28837 13 2 0FE2FEB8349C1CBD2E6649F1B4D4FF0B3CAA6B4DB0025E1BE98CBC6A BA525199
