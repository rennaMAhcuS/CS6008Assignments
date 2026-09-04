* An attacker who later compromises a single key can decrypt the messages
  exchanged with that key.
* That is an interval of `E2E_REKEY_INTERVAL_SECS`
* Since after that period ends a newer keypair is used, which is independent of
  this previous keypair, the attacker has to do the effort again to get this
  keypair
* In the first case, one such compromise compromises the whole history of
  conversation between A, B.. way more catastrophic compared to a 1 min
  interval window.

## Race avoidance
* both clients run their own 60s timer, so both could send `__E2E_INIT__` to
  each other around the same time, each deriving from a different keypair
  pair - they'd end up on different keys and nothing would decrypt
* fix: on getting an `__E2E_INIT__` while we've already got our own un-ACKed
  one out to that same peer, break the tie by username - smaller username
  stays initiator and ignores the incoming INIT, the other drops its own
  attempt and just responds normally. only one side's negotiation completes
  per round, so both always land on the same key

Working evidence in `reports/phase5/screenshots/working.png`, the shared key is
recycled every 1 minute, with fingerprints printed.

The topology is the same as in phase2, with mallory absent
