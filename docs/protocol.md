# Palagos Wire Protocol

Version 3. Integers are big-endian. Each packet travels in one transport frame (see §4), so its length is implicit.

## 1. Packet

```text
 offset  size  field
      0     1  Version (3)
      1     1  Type: 1 Init, 2 Resp, 3 Data, 4 Allow
      2     8  Epoch: session id (see §2)
     10    32  Sender fingerprint    = SHA-256(sender's Ed25519 public key)
     42    32  Recipient fingerprint = SHA-256(recipient's Ed25519 public key)
     74     …  Body
```

The first 74 bytes are the **prefix**. The relay reads only the recipient fingerprint, and checks that the sender fingerprint is the one that logged in.

| Type | Body |
|---|---|
| Init | `a` (32, X25519) ‖ Ed25519 signature over `prefix ‖ a` |
| Resp | `b` (32, X25519) ‖ Ed25519 signature over `prefix ‖ b ‖ a` |
| Data | `DHs` (32) ‖ `PN` (4) ‖ `N` (4) ‖ nonce (24) ‖ XChaCha20-Poly1305 ciphertext, AD = `prefix ‖ DHs ‖ PN ‖ N` |
| Allow (4) | To the relay only, with recipient = sender: the fingerprints (32 bytes each) of the sender's contacts, who may queue packets for it |

Data packets carry no signature: the AEAD under a key only the two peers hold already authenticates them, and the absence of signatures keeps conversations deniable.

## 2. Handshake

```text
Alice                                                   Bob
  Init(epoch E, a, sig_A)  ───────────────────────────▶   verify sig_A, Ratchet(b, a, responder)
                           ◀───────────────────────────  Resp(epoch E, b, sig_B over … ‖ a)
  verify sig_B, Ratchet(a, b, initiator)
```

- **Epoch** = Unix time in nanoseconds when the Init was created, with the lowest bit replaced by `1` if the initiator's fingerprint is greater than the responder's. Two handshakes started at the same instant in opposite directions therefore never share an epoch.
- The signatures cover both fingerprints and the epoch, so a handshake cannot be replayed to another peer or reused for another session. The Resp signature also covers `a`, binding it to that Init.
- Either side can send as soon as it holds the session (see `docs/math.md` §5).
- A contact keeps up to 4 sessions. Data packets name theirs by epoch; messages are sent on the session with the highest epoch. If both sides start a handshake at the same time, both sessions get established and both sides converge on the newer one, without losing any message.
- A retransmitted Init (same epoch) is answered with the stored Resp until the first Data packet of that session arrives. An Init older than every kept session is ignored.
- An Init left unanswered for 72 hours, the time a relay keeps it, is replaced by a new one.

## 3. Message keys

See `docs/math.md`: §5 covers the Double Ratchet KDFs and §6 the handling of skipped, reordered and replayed messages.

## 4. Transport

Each frame is a 4-byte length followed by the payload, at most 64 KiB. Besides packets, two kinds of frame exist, on relay and direct connections alike:

| Frame | Meaning |
|---|---|
| empty | keep-alive, sent every 2 minutes; a connection silent for 4.5 minutes is dropped |
| 1 byte | receipt for the oldest packet not yet answered on this connection: `1` accepted, `2` refused |

Every packet is answered with a receipt, in order. **Accepted** means the receiver has stored the packet durably: the relay once it is on disk, a client once it has processed and saved it. **Refused** means it will not store it now (full mailbox, quota, a sender who is not a contact); the sender keeps the packet and tries again later.

A message is encrypted once. The resulting packet is saved, and sent again, byte for byte, until it is accepted, so retries never advance the ratchet; a duplicate that does get through fails decryption as a replay. A message shows as sent only once accepted.

## 5. Relay

1. The relay sends a 32-byte random challenge.
2. The client answers with `public key (32) ‖ Ed25519 signature over "palagos-v1-relay-login" ‖ challenge ‖ relay key`. The relay key is an optional secret (`PALAGOS_RELAY_KEY`); a relay without one uses the empty string.
3. The relay confirms with an empty frame, or closes the connection.
4. The client sends an Allow packet listing its contacts, again whenever its contacts change.
5. Only then does the relay deliver, in order, the packets queued for that fingerprint whose senders are on the list, followed by new ones as they arrive. It deletes a packet once the client's receipt arrives. Delivery is at-least-once in both directions.

The relay accepts a packet only if its sender fingerprint is the one that logged in. Then:

- From one of the recipient's **contacts** (on its Allow list), any packet: at most 250 queued per sender and 1000 per mailbox.
- From a **stranger** (anyone else, or anyone before the recipient's first Allow list), only an Init whose signature the relay verifies with the key the sender logged in with: at most 2 per sender and 32 per mailbox. It **waits**, undelivered, until the recipient puts its sender on the list, so that a first message can wait for someone who has not added its sender yet, or has never connected.

Limits:
- 72 hours per packet;
- 256 MiB in total, of which 16 MiB for strangers' Inits; allow lists and mailboxes count against the contacts' share;
- data packets no larger than a 32 KiB message needs;
- 300 packets at once per connection, then 20 per second.

A refused packet stays with its sender, which retries. A full mailbox refuses new packets instead of evicting queued ones. With `-data`, mailboxes and Allow lists are written to disk (atomically, at most 50 ms after a packet arrives) before the sender's receipt.

## 6. Client state file

The state file is JSON holding the identity seed, the contacts, their sessions and the message history. When `PALAGOS_PASSPHRASE` is set, the file is:

```text
"PALAGOS1" ‖ salt (16) ‖ nonce (24) ‖ XChaCha20-Poly1305(key, nonce, JSON)
key = Argon2id(passphrase, salt, t=3, m=64 MiB, p=4)
```
