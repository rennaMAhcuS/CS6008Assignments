## Working

### PKI Setup

* There's a CA named "A1-CA" I generated, with it's cert (self-signed) `ca.crt`
  and key `ca.key`.
* I also generated a key for server: `server.key`, and made CA sign it:
  `server.crt`, with decent expiry params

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

### Flow
* Before any DH flow starts, server signs it's DH key with `server.key` and
  sends both `server.crt`, this DH pubkey, and it's signature blob to the
  client. Check `src/server.cpp:Server::dh_send_pubkey` for more.
* Client first gets the `server.crt`, verifies that it's signed by the pubkey
  in `ca.crt` (which is assumed to be public and baked in all clients,
  servers). It also checks for the CN field to be "chatserver".
* Client then sends it's pubkey unsigned. We could make it sign for client side
  auth (similar to mTLS), but we felt it's too much for now.
* Client also checks whether the signature for DH key matches with the pubkey
  in `server.crt`. This way the server is proving that it has the private key
  corresponding to `server.crt`, only then could it sign the DH pubkey.
* If any of this fails, client just disconnects, with an appropriate err msg.

### MITM Attacks we did
* One was the plain mitm from phase2, which has no info abt sending/checking
  certs, so the client sees garbage from the mitm, and rejects it.
* There's another attack in `src/pop_test.cpp` which emulates a mitm having
  `server.crt`, but not the relevant `server.key`.. which is supposed to be
  secret. So here it uses a `dummy.key` for doing all the ops `server.key` did
* The client again detects it, when the signature verification fails, and hence
  this mitm attack is useless.
* In all these attacks, client disconnects before sending even username,
  password giving no useful info abt the communication.
* Relevant images are in `screenshots` folder, showing how the MITM attacks
  fail in both the cases.

### VM Topology
The topology was exactly same as in phase 2, please refer to that report.
