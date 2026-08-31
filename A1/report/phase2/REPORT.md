## Protocol Description
We're using Diffie-Hellman algorithm with `g = 2` and `p` as according to the
2048-bit prime number group from [RFC
3526](https://www.rfc-editor.org/info/rfc3526/#section-3)

* Server generates a random private key on startup, which it uses throughout
  its lifetime, say `s_priv`
* Similarly client generates `c_priv`
* After each connection with client, server sends `g ^ s_priv mod p` say
  `s_pub`, it also expects the client to send `g ^ c_priv mod p`, i.e `c_pub`.
* Using this they derive a 256B shared secret.

* The shared key used in AES-GCM for communication is a SHA256 hash of this,
* We use this hash instead of the plain key because the original shared secret
  isn't randomly distributed, i.e an Eve can distinguish a sequence of this
  keys from a random number sequence with non-negligible probability.
* The hash we use (SHA256) guarantees that the 32B shared key we're getting is
  random enough that no such PPT (polynomial probabilistic time) Eve exists.

### Fingerprints
* Both server, client print their fingerprints on connection just to verify
  that they have arrived at the same shared key. This is just a hash of the
  shared secret.

## Wireshark Captures
The setup has 3 VM's: `fedora-1` has the server. `fedora-2,3` had the two
clients. The traffic is analyzed from the virtual bridge provided by the VM
manager (`libvirt` in my case), where every packet exchanged by the VMs can be
observed.

Images `screenshots/*-server.png` show a payload packet between the client and
the server, we see that nothing in this is readable, even though the messages
exchanged were just plaintext and readable. This can be compared with phase1
report's `screenshots/packets.png` where we can clearly see and read the
plaintext.

The whole stream of bytes exchanged between each client and server is shown in
`screenshots/*-server-stream.png`, ensuring that nothing is readable indeed, we
can compare it with phase1's `screenshots/*-server-stream.png`, where a lot of
chunks are readable.

## Tamper Detection
A malicious client implementation is written in `src/tamper_test.cpp` which
does the auth phase and then encrypts a message from derived secret key, but
just flips one byte in the ciphertext, the server displays that there was a
failure in decryption in its logs. Image at `screenshots/tampered.png`. A lot
of the code in the implementation is just copy-paste of server, client
implementations.

## MITM Attack
* The setup has 4 VM's: `fedora-1` is the server again. `fedora-2` is a client
  which connects to actual server. Mallory is running its malicious program
  `mitm` (implementation in `src/mitm.cpp`) in `fedora-4`. There's another
  client `fedora-3` which is configured to send all its packets to `fedora-4`.
  In real life, this could be a proxy.

* IPs recorded, for what's in the images:
    - `fedora-1`: 192.168.122.208
    - `fedora-2`: 192.168.122.66
    - `fedora-3`: 192.168.122.47
    - `fedora-4`: 192.168.122.143

* The malicious program at `fedora-4`, initially does a DH exchange with
  `fedora-3` and also with `fedora-1` (server), and then just relays the
  packets from client to the server, and responses from server back to the
  client. this creates an illusion to the client that its securely connected
  to the server. But this can read each packet, as the secure channel between
  client and mallory breaks at mallory.

* The image attached at `screenshots/mitm.png` shows the attack. `fedora-2`
  client is awez, who's securely connected to server. `fedora-3` is mohana
  who's instead connected to the mallory which is acting as man in the middle.
  And is able to read messages that mohana expects only him, awez and server
  can read.

* The mitm part also shows two fingerprints, confirming that its performing DH
  with both server and client.

* One way victim could've detected such an attack was by confirming the
  fingerprint with the server through an out of band channel, where we know
  mallory doesn't exist. Anyways, mostly mallory won't look at the fingerprint,
  and modify it.

* In real life this goes unnoticed as users aren't expected to know about
  fingerprints and verify that they're same allowing mallory to easily slip
  away
