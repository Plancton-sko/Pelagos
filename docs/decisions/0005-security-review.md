# ADR 0005: Security review of the rewritten engine

## Context
After the rewrite in [ADR 0004](0004-working-engine.md) passed every test, the code was reviewed for bugs and security problems. Two were confirmed with exploits before being fixed: a forged message accepted by a fresh session, and offline retries that broke sessions.

## Findings and fixes

| Severity | Problem | Fix |
|---|---|---|
| Critical | Until the initiator's first message, the responder had no receiving chain. A message key derived from that empty chain is public, so anyone who saw the handshake could forge a message the responder accepted as authentic. | `Decrypt` refuses packets when there is no receiving chain. Test: `TestNoForgeryBeforeFirstMessage`. |
| High | Each send attempt while offline encrypted the queued messages again, advancing the ratchet. After a few hundred attempts the receiver had to skip more than 1000 keys and refused every later message. | Nothing is encrypted, and no handshake started, before a connection exists; at most 100 messages are encrypted per attempt. Test: `TestOfflineRetriesDoNotBreakTheSession`. |
| High | Two processes on one profile (CLI and `serve`, say) shared ratchet state, reusing message keys under a constant nonce. | Profiles are locked (`<state>.lock`), and every message uses a random 24-byte XChaCha20 nonce, so a reused key no longer leaks plaintext. |
| Medium | A crash could leave an empty or truncated state file, which was then treated as a new install: a new identity replaced the old one. | Writes are atomic and fsynced (`internal/fsutil`); an existing empty file is an error. |
| Medium | Cookie authentication sent the Tor cookie to whatever listened on the control port. | SAFECOOKIE: Tor proves it knows the cookie first, and the cookie itself is never sent. Dial and handshake have a 30 s timeout. |
| Medium | A full relay mailbox evicted its oldest packets, so a flood could erase queued messages. | A full mailbox refuses new packets instead. |
| Medium | A contact could rewrite the terminal with escape sequences, carriage returns or bidi overrides. | The CLI replaces them; continuation lines are indented. |
| Medium | Message size was bounded only by the transport frame. | 32 KiB per message, checked when sending. |
| Low | Unbounded stored skipped keys; duplicate queued Resp packets; two contacts with the same name; HTTP servers without header timeout; UI could be framed; a failed save still acknowledged the packet; the relay exited when a save failed; the C bridge's start and stop raced. | Each fixed where it occurs. |

## Known limits, not fixed here
- Logins are free, so many identities can still fill a relay or a mailbox until packets expire or are fetched (denial of service, not loss of queued messages).
- A message is marked sent once written to the relay connection. The relay does not confirm receipt, so a crash of the relay within a minute of receiving a packet can lose it silently. Direct mode is at-most-once for the same reason.
- `-socks ""` dials contact addresses directly: only for tests and trusted networks.
- `-http` on a non-loopback address exposes the API over plain HTTP, protected only by its token.
- Each save rewrites the whole state file, so very long histories make saving slower.

All but the last were addressed next, in [ADR 0006](0006-receipts-and-desktop-app.md).

## Consequences
- The wire format is now version 3: data packets carry 24 more bytes (the nonce). Version 2 clients and relays reject version 3 packets, and the reverse, so every client and the relay must be upgraded together.
- A profile cannot be used by two processes at once: stop `palagos serve` before running `palagos add` on the same profile.
