### PKI setup

```bash
# CA's priv key
$ openssl genrsa -out ca.key 2048

# CA's cert
$ openssl req -x509 -new -key ca.key -sha256 -days 3650 \
    -subj "/CN=A1-CA" -out ca.crt

# Server's priv key, CSR
$ openssl genrsa -out server.key 2048
$ openssl req -new -key server.key -subj "/CN=chatserver" -out server.csr

# CA signed server CSR
$ openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -days 825 -sha256 -out server.crt
```

Dummy key for proof of possession test:
```
$ openssl genrsa -out pki/dummy.key 2048
```
