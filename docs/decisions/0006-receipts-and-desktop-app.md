# ADR 0006: Receipts, allow lists and the desktop app

## Context
The security review ([ADR 0005](0005-security-review.md)) left four problems open: a flood of throwaway identities could fill mailboxes; a message counted as sent once written to a socket, so a relay crash could lose it silently, and direct mode was at-most-once; a contact code could make a client without Tor connect to any server; and the API could listen on a public address over plain HTTP. There was also no desktop application, only a browser tab.

## Decision
- **One receipt per packet**, on relay and direct connections alike: a one-byte frame, `1` accepted or `2` refused. The relay accepts a packet only once it is on disk (a write at most 50 ms after it arrives, shared by a burst); a client only once it has processed and saved it.
- **Encrypt once, resend identical.** A message's packet is saved before it leaves and sent again, byte for byte, until accepted. Retries never advance the ratchet, so the earlier "connect before encrypting" rule is now only an optimisation.
- **Allow lists.** After login a client sends an Allow packet (type 4) with its contacts' fingerprints; the relay then queues packets for it only from them, at most 250 per sender. Until a user has sent a list, anyone may queue for them, so a first message can wait for someone who has never connected.
- **Relay access key.** The login signature also covers an optional secret. The Docker image generates one on first start and prints it with the address, so a home relay is private by default.
- **Without Tor, local addresses only**: `-socks ""` dials loopback and private-network IPs only. **The API listens on loopback only.**
- **Desktop app** `palagos-gui`: the existing web UI in a native window, using GTK 3 and WebKitGTK 4.1 directly through about 60 lines of cgo, rather than a webview library (the Go binding of webview still requires WebKitGTK 4.0, which current distributions no longer ship). The web view is ephemeral (no cache or storage on disk), may only show the app's own origin, and is granted only the notification permission. Windows and macOS open the same UI in the browser until a native window is written for them.
- **Settings in the app.** The relay address and key can be chosen in the UI and are saved in the profile; `Run` reconnects without a restart, and network errors (a wrong key, Tor missing) are shown in the UI instead of ending the process. An encrypted profile is unlocked from the UI (`client.Locked`).

## Consequences
- Nothing is lost silently: a message shows as sent only once stored by the relay or the peer. A refused message stays pending and is retried.
- The relay learns each user's contact list. It could already infer it from traffic.
- Relays and clients must be upgraded together (login confirmation, receipts and Allow packets). Relay data files from before are moved aside as `.bad` on start, as their version 2 packets could not be decrypted anyway.
- The relay writes its mailbox file far more often. Its size is bounded (256 MiB), but a busy relay with large mailboxes would want per-user files.
- On an open relay, identities that list each other can still fill the relay's total space; this delays messages and loses none. The access key closes that for private relays.
