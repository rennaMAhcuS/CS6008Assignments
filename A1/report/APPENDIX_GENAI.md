# Appendix: Generative AI Usage

We used Claude (Anthropic, via Claude Code) throughout this assignment, for
conceptual/explanatory help and implementation help at few places. This
appendix summarizes the prompts used, grouped by phase. Where a single session
covered many small back-and-forth messages, We've summarized the categories of
prompts rather than reproducing every line verbatim.

## General / setup
* Help setting up and debugging the libvirt VM topology (fedora-1..4),
  firewalld connectivity issues between VMs, and rsync commands to sync
  code across VMs for each phase's demo.
* "check fedora-2's ip now" and similar VM-IP-lookup requests during
  multi-VM demo setup.

## Phase 2
* Conceptual questions on implementing Diffie-Hellman from first principles
  with OpenSSL's `BIGNUM`/`BN_mod_exp`
* Conceptual walkthrough of AES-256-GCM via the OpenSSL EVP API
  (encrypt/decrypt, nonce/tag handling).
* Design discussion on the `Reader`/`Writer`/`SecureReader`/`SecureWriter`
  class hierarchy (why `fetch`/`send` need to be `virtual`, `std::byte` vs
  `uint8_t` for the wire buffers).
* "can you thoroughly go all over phase 2 code to **find** critical mistakes"
  over the Phase 2 codebase (server, client, crypto, dh, mitm, tamper_test),
  which surfaced many bugs: an off-by-one on `MAX_ONLINE`, a server logging
  plaintext passwords, a `/quit` mid-batch bug, an mitm.cpp `poll()` loop that
  never exited on peer disconnect, and a misleading usage string.
* Design discussion (and explicit pushback from me) on whether the MITM and
  tamper-detection tools should subclass `Client`/`SecureWriter`

## Phase 3
* Help debugging OpenSSL CLI commands for generating the CA, server CSR, and
  signed cert.
* Design discussion on where to place cert-loading/verification code
  (factoring a new `pki.hpp`/`pki.cpp` module out of `common.hpp`,
  mirroring the existing `dh.hpp`/`dh.cpp` split)
* Code review requests on `mitm.cpp` and a new `pop_test.cpp` tool
  (proof-of-possession bypass test using a `dummy.key` instead of the real
  `server.key`)

## Phase 4
* Multiple rounds of code review on the `/e2e` handling in `client.cpp`,
  outputs of which helped in fixing a few bugs

## Phase 5
* Design discussion on what the 60-second rekey timer needs to touch:
  whether it applies per-peer or globally, and how to wire a periodic
  check into the existing `poll()`-based event loop.
* "so acc to our current impl, just sending an __E2E_INIT__ would be
  enough... this would also not lead to any races as described in point
  3 right?": We proposed an approach and asked Claude to check it for
  correctness; Claude found it was NOT race-free and explained the
  concrete failure scenario (both sides overwriting each other's pending
  handshake state).
