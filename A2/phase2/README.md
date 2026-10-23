- Plain DNS can be forged by someone on-path, like the `attacker` container here
- The resolver in no way checks the authenticity of the DNS response
- The responses are in plaintext, so an on-path attacker can selectively modify
  few responses, as we're doing with A responses to `example.com` here
- In `attacker/spoof.c:51`, we're checking the field in the DNS response which
  corresponds to who the `A` response is for, whether it's equal to
  `example.com`. Hence the non-target names are untouched.
