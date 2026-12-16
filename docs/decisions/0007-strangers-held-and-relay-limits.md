# ADR 0007: Strangers' handshakes are held, and the relay's limits

## Context
A test reproduced a loss in the most common first conversation. Alice adds Bob and writes; Bob installs the app and connects before adding her. The relay delivered Alice's Init on Bob's first login; Bob's client refused it, since she was not a contact yet, and the relay deleted it. Alice had a receipt, so her client waited 6 hours before starting a new handshake.

Reviewing the relay showed more:
- Delivery began at login, before the client's allow list. Allow lists are persisted, so a client that had not registered on this connection, an outdated one for instance, still got packets.
- Allow lists and mailboxes were not counted against `MaxBytes`, so throwaway identities could grow memory and the mailbox file without bound.
- Any identity could queue up to 250 packets of any kind in the mailbox of a user who had never logged in.
- `expire` marked the mailboxes changed every minute even when nothing expired, rewriting the whole file. It could also drop a packet already written to a connection, after which the next receipt deleted the wrong packet.
- There was no rate limit per connection.
- In the container, the relay ran as root and as PID 1, so an exited Tor became a zombie and the relay kept running without an onion service.

## Decision
- **Delivery starts only once the connection has sent its allow list**, and covers only packets from senders on it.
- **Two shares of space.**
  - A recipient's **contacts** may queue any packet, within the existing quotas (250 per sender, 1000 per mailbox).
  - Anyone else, a **stranger**, may queue only an **Init whose signature the relay verifies** against the key the sender logged in with. Such an Init **waits** until the recipient lists its sender, or it expires after 72 hours.
  - Strangers get at most 2 Inits per mailbox each, 32 per mailbox and 16 MiB in all. Contacts keep the remaining 240 MiB, which strangers cannot touch.
  - Allow lists and mailboxes count against the contacts' share.
  - A mailbox created only by a login, with no list and no packets, is deleted when the connection closes.
- **Rate limit:** a connection may send 300 packets at once, then 20 per second; beyond that its packets are refused, so the sender keeps them and retries.
- **Size limit:** a data packet larger than a 32 KiB message needs is refused.
- **Expiry** skips packets awaiting a receipt, and marks the mailboxes changed only when it removes something.
- **Clients** start a new handshake after `MailboxTTL` (72 hours) instead of 6 hours, since a held Init is no longer lost, only expired.
- **Container:**
  - Tor and the relay run as the user `palagos`, and tini is PID 1. Volumes owned by root are handed over on start.
  - The entrypoint stops the container if Tor or the relay exits, so that Docker restarts it, and gives up if Tor publishes no address within 120 s.
  - The access key is written atomically.
  - A `HEALTHCHECK` runs `palagos-server -probe`, which waits for the relay's login challenge.
  - The compose file drops every capability except those the entrypoint needs.

## Consequences
- A first message reaches its recipient as soon as they add the sender, within 72 hours, with no retry needed.
- Before a recipient adds someone, that person can send only a handshake. Messages follow once the session exists, which already required the recipient to add them.
- Identities that list each other can still fill the contacts' share of an open relay; this delays messages and loses none. A relay with an access key, the default in the container, admits only people who know it.
- Throwaway identities can fill the strangers' share, which delays first contacts until both sides have added each other, and never affects contacts.
- Clients from before this change work unchanged: they already send their allow list after each login.
