## E2E setup

* In DH, when I say pubkey, it's g^privkey mod p.
* an `/e2e` command from client sends an `__E2E_INIT__` msg, with the DH pubkey
* this DH pubkey is generated for every target client's and every new `/e2e`,
  we'll generate this new keypair. And send it to the relevant user.
* Upon receipt of every `__E2E_INIT__`, it extracts the pubkey, generates it's
  own keypair, and sends the relevant pubkey. It also calculates the shared key
  and stores it in a map (username -> this key state).
* Upon receipt of every `__E2E_ACK__`, it calculates the shared key and stores
* And in future if a message is being sent to any username, which is stored in
  the map, it'll encrypt the message with this shared key.
* Server can't read the text, but still prints this encrypted ciphertext.
* Server could still MITM this, as there's no certificates involved as in
  phase3

The topology is the same as in phase2, with mallory absent
