# AS3 Attacks - Build & Run

Proof-of-concept attacks against the AS3 Double Ratchet lab
(`s4ch1n/as3:latest`, see `../../docker-compose.yml` and `../../protocol.md`).

- `attack0.cpp` - message-counter inflation -> skipped-key resource exhaustion
- `attack1.cpp` - Prekey Pogo (one-time-prekey exhaustion DoS)
- `attack2.cpp` - malicious server / fake-key MITM on the X3DH handshake

## Dependencies

- A C++17 compiler (`g++`).
- `libsodium` dev headers (attack2 only): `pkg-config --exists libsodium`.
  - Debian/Ubuntu: `sudo apt install libsodium-dev`
  - Arch: `sudo pacman -S libsodium`
- The lab running locally. The server publishes host port 9000:

```sh
cd ../..            # directory with docker-compose.yml
docker compose up -d as3_server
docker compose run --rm bob        # terminal: registers + publishes bob's bundle
```

Reset between attacks (brief says "clear client state before each attack"):

```sh
docker compose down -v             # wipes server memory AND the as3state volume
```

## Build

```sh
g++ -O2 -std=c++17 -o attack0 attack0.cpp
g++ -O2 -std=c++17 -o attack1 attack1.cpp
g++ -O2 -std=c++17 -o attack2 attack2.cpp $(pkg-config --cflags --libs libsodium)
```

---

## attack0 - counter inflation (resource exhaustion)

The receiver derives and buffers every skipped message key up to the
attacker-chosen header field `n` BEFORE the AEAD tag is checked, and the lab
does NOT enforce the spec's `MAX_SKIP = 1000` cap. One ~100-byte frame with a
large `n` makes the victim allocate ~270 bytes x n of RAM and burn CPU for
seconds; it is freed only after authentication fails (the client rolls back on
AEAD failure), but the transient peak OOM-kills the client.

`attack0` is the on-path MITM relay from the brief (Bob reaches the server
through it). It learns Bob's current ratchet `dh` from one real frame, then
answers Bob's polls with forged high-`n` frames:

```sh
./attack0 9100 127.0.0.1 9000 1000 40
#          |    |         |    |    `- forged frames per intercepted poll
#          |    |         |    `------ n advance per frame
#          |    `---------'----------- upstream real server
#          `----------------------- port Bob connects to
# then start Bob through it:
docker compose run --rm bob /client --server-addr host.docker.internal --port 9100
```

### Measuring impact (Task C)

Our build sandbox forbids inbound listeners, so the impact numbers were taken
with the equivalent **no-listener** driver in `measure_attack0.sh`: register an
`alice` impostor (the `register`/`send` path accepts it) and inject one forged
frame with gap `n` straight into Bob's mailbox, then bring Bob online and sample
`docker stats`. Reproduce with:

```sh
./measure_attack0.sh 250000 1000000 4000000 8000000 16000000
```

The measured curve (peak memory and processing time vs `n`) is
`attack0_impact.png`. Summary:

| gap `n`   | peak client RAM | processing time |
|-----------|-----------------|-----------------|
| 250,000   | 85 MiB          | ~1 s            |
| 1,000,000 | 288 MiB         | ~1 s            |
| 4,000,000 | 1.1 GiB         | ~6 s            |
| 8,000,000 | 2.2 GiB         | ~11 s           |
| 16,000,000| 4.3 GiB         | ~23 s           |

---

## attack1 - Prekey Pogo (OPK exhaustion)

`fetch_bundle` is unauthenticated and consumes one one-time prekey per call;
when the inventory hits zero the server **refuses** `fetch_bundle` entirely, so
no honest party can start a NEW session with the victim while they are offline.

```sh
./attack1 127.0.0.1 9000 bob 50
```

Expected: `count` drops 4,3,2,1,0 then `DENIED: no one-time prekeys available
for bob`. No crypto, no special network position (the brief's Mallory is an
ordinary client).

---

## attack2 - malicious server / fake-key MITM

The client fetches identity + prekeys from the server (trust-on-first-use, no
pinning), does **not** verify the signed-prekey signature (the real client logs
`warn: SPK sig NOT verified`), and offers no safety-number comparison. A
malicious server therefore answers `fetch_bundle` with its own keys; Alice
cannot tell, so the server runs `x3dh_respond` and reads her plaintext, then
re-encrypts to the real Bob.

Self-contained proof (runs anywhere, validates the X3DH + ratchet crypto
against `protocol.md`):

```sh
./attack2 selftest
```

Live malicious server (deploy on a host whose Docker allows inbound to the
listener; point Alice at it):

```sh
./attack2 server 9300 127.0.0.1 9000
docker compose run --rm alice /client --server-addr <this-host> --port 9300
```

Note: a malicious *client* cannot do this - the server authenticates `publish`
("not your account"). The attack requires the malicious *server* position, as
the brief specifies.
