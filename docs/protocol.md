# Palagos Wire Protocol

Version 3. Integers are big-endian. Each packet travels in one transport frame (see §4), so its length is implicit.

## 1. Packet

```text
 offset  size  field
      0     1  Version (3)
      1     1  Type: 1 Init, 2 Resp, 3 Data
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
- An Init left unanswered for 6 hours is replaced by a new one, for example when the relay expired it.

## 3. Message keys

See `docs/math.md`: §5 covers the Double Ratchet KDFs and §6 the handling of skipped, reordered and replayed messages.

## 4. Transport

Each frame is a 4-byte length followed by the payload, at most 64 KiB. Over a relay connection, two special frames exist:

| Frame | Meaning |
|---|---|
| empty | keep-alive, sent every 2 minutes; a connection silent for 4.5 minutes is dropped |
| 1 byte | acknowledges the oldest packet the relay delivered on this connection |

## 5. Relay

1. The relay sends a 32-byte random challenge.
2. The client answers with `public key (32) ‖ Ed25519 signature over "palagos-v1-relay-login" ‖ challenge`.
3. The relay then delivers, in order, every packet queued for that fingerprint, followed by new ones as they arrive. It deletes a packet only once the client acknowledges it, after the client has processed and saved it. Delivery is therefore at-least-once; duplicates fail decryption harmlessly.

Limits: 1000 packets per recipient, 256 MiB in total, 72 hours per packet. A full mailbox refuses new packets instead of evicting queued ones, so flooding it cannot erase messages already waiting. With `-data`, queued packets survive relay restarts.

## 6. Client state file

The state file is JSON holding the identity seed, the contacts, their sessions and the message history. When `PALAGOS_PASSPHRASE` is set, the file is:

```text
"PALAGOS1" ‖ salt (16) ‖ nonce (24) ‖ XChaCha20-Poly1305(key, nonce, JSON)
key = Argon2id(passphrase, salt, t=3, m=64 MiB, p=4)
```
