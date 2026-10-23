$TTL 3600
@   IN  SOA tld-ns.com. admin.tld-ns.com. (
            1 3600 900 604800 3600 )

@               IN  NS  tld-ns.com.
tld-ns.com.     IN  A   172.16.3.20

example.com.                IN  NS  domain-ns.example.com.
domain-ns.example.com.      IN  A   172.16.3.30
example.com.		IN DS 16865 13 2 958220874F74A96FBF1FB20DB3D6B13141E9050C9929FD124A2BB64F C70943DC
