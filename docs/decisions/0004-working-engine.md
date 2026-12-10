# ADR 0004: A Working Engine Instead of Isolated Parts

## Context (December 2026)
The tests passed, but the system could not deliver a message:

- `Manager.SendTextMessage` never ran a handshake, so it always failed with "unestablished session".
- The web UI only saved sent messages locally, and nothing ever read from the network.
- The identity and contacts were lost at every restart.
- The Double Ratchet ignored its skipped-message keys, so out-of-order messages failed. Its state advanced even when decryption failed, so one bad packet broke the session for good. The responder could not send first.
- The relay trusted any client's claim to a fingerprint, so anyone could drain another user's mailbox.
- The UI's API returned the private key, without authentication, to any page able to reach 127.0.0.1. Contact names were rendered with `innerHTML`, which allowed XSS.
- PIN pairing could be brute-forced offline: 10⁶ PINs, well under a second. It also only carried one side's key.
- The Bluetooth transport was a stub. The relay's `.onion` address and identity changed at every restart.

## Decision
- **One engine** (`pkg/client.Node`) owns a persisted state, a single sender goroutine, handshakes and receiving. The CLI, the web UI, the HTTP API and the C bridge are thin layers over it. The web UI and native apps share one token-protected HTTP API: the old `daemon` and `web` servers were two partial copies of it, and the bridge now starts that same API instead of duplicating it.
- **A correct Double Ratchet**: skipped keys are used, decryption is transactional, and either side can send first.
- **Multiple sessions per contact**, looked up by epoch, so simultaneous handshakes and peer resets never lose messages.
- **Relay with signed login, acknowledgments and persistence**, so delivery is at-least-once even when the relay restarts.
- **Safety numbers** replace PIN pairing.
- **Optional encryption of the state file.**
- **Removed** because they were unused or redundant: the Bluetooth stub, the replay window (the ratchet already rejects replays), the relay's server identity (the `.onion` address already authenticates the relay), and trivial wrappers around the standard library.

## Consequences
- Production code went from about 4,100 lines to about 2,000, including the web UI. The Go tests went from 750 lines to 950, and they now exercise real behavior: relay delivery between clients who are never online together, restarts, simultaneous handshakes, direct mode, and forgery and replay attempts.
- `scripts/check.sh` runs the whole system end to end: the CLI, the API, the C library, direct mode and real Tor onion services. All of it passed on 2026-12-10, except the Docker build, which was not run.
- Wire format version 2 is not compatible with version 1. No version 1 deployment carried real data.
- Bluetooth would return as a `transport.Dial`-compatible implementation, once a real platform implementation exists.
