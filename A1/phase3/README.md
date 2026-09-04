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

### Usage

```sh
❯ ./bin/server -h
Usage: ./bin/server [ip] <port>
  ip    address to bind to (default: 0.0.0.0)
  port  port to listen on
❯ ./bin/client -h
Usage: ./bin/client <server-ip> <server-port> <username> <password> [--signup]
❯ ./bin/mitm -h       
Usage: ./bin/mitm <ip> <port>
  ip    server's ip addr
  port  server's port
❯ ./bin/pop_test -h
Usage: ./bin/pop_test <listen-port> <server-ip> <server-port>
  listen-port  port to listen on for the victim client
  server-ip    real server's ip addr
  server-port  real server's port
```
