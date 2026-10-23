$TTL 3600
@   IN  SOA example.com. admin.example.com. ( 1 3600 900 604800 3600 )
@       IN  NS  example.com.
@       IN  A   172.16.1.30
www     IN  A   172.16.1.30
