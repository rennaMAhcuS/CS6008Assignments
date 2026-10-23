$TTL 3600
@   IN  SOA domain-ns.example.com. admin.example.com. (
            1 3600 900 604800 3600 )

@                       IN  NS  domain-ns.example.com.
domain-ns.example.com.  IN  A   172.16.3.30

@       IN  A   172.16.1.20  ; For example.com
www     IN  A   172.16.1.20  ; For www.example.com
