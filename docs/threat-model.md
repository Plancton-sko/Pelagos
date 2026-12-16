# Palagos Threat Model

| Adversary | Capabilities | Protected? | Limits |
|---|---|---|---|
| **Passive network observer** | Records all traffic | **Yes.** Content is encrypted. Over Tor, IP addresses and locations are hidden. | Without Tor (`-socks ""`), IP addresses are visible; the client then dials only local-network IP addresses, so a contact code cannot point it at an outside server. Packet sizes and timing are always visible. |
| **Active network attacker** | Drops, injects, modifies or replays packets | **Yes.** AEAD over header and body, signed handshakes, and message keys used only once. Forged or corrupted packets do not affect the session. | Can block communication (denial of service). |
| **Malicious relay** | Full control of the relay | **Content: yes.** The relay holds no keys and cannot forge packets. It cannot drain another user's mailbox, because login requires a signature. | It sees which fingerprints exchange packets, when, and how large they are. It can drop, delay or reorder packets; it learns each user's contact list from the Allow packet. A message counts as sent once the relay confirms it is on disk; an honest relay loses it only if its disk does. |
| **Flooding a relay** | Logs in under many identities and sends junk | **Mostly.** Contacts and strangers have separate shares of the relay's space. A user's contacts may queue packets for them, at most 250 each, in 240 MiB reserved for contacts. Anyone else may only queue a handshake whose signature the relay checks: 2 per sender and 32 per mailbox, in 16 MiB in all, held until the user adds the sender. Queued messages are never evicted; refused packets stay with the sender and are retried, so nothing is lost. Each connection is rate-limited. With an access key, only people who know it can log in at all. | On an open relay, identities that list each other can still fill the contacts' share, and throwaway identities the strangers' share, which holds up first contacts until both sides have added each other. This delays messages, it does not lose them. |
| **Malicious contact** | Sends crafted messages | **Yes.** Messages are limited to 32 KiB; the terminal client replaces control characters and bidi overrides, and the web UI renders text only. | |
| **Key substitution when exchanging contact codes** | Replaces a contact code in transit | **Yes, if users compare safety numbers.** A forged half requires a ~2¹⁰⁰ second preimage. | Users who skip the comparison are not protected. |
| **Later compromise of keys** | Steals the current state, then reads old traffic | **Forward secrecy.** Message keys are deleted after use; chain keys are one-way. | The message history is in the state file, so encrypt it. |
| **Temporary state theft** | Reads the state once, then loses access | **Post-compromise security.** The next DH ratchet step adds fresh secrets. | Not if the attacker keeps access to the device. |
| **Stolen device** | Has the state file | **Yes, with `PALAGOS_PASSPHRASE`** (Argon2id + XChaCha20-Poly1305). | Without a passphrase, the file is only protected by its 0600 permissions. Malware running as the user can read memory. |
| **Local programs and web pages** | Call the HTTP API on 127.0.0.1 | **Yes.** Every API call needs a random token; the API listens on loopback only; responses are marked `no-store`, and the desktop app's web view keeps no cache or storage on disk. The UI never shows the private key. | Anyone who has the token has full access. |
| **Quantum computer** | Runs Shor's algorithm | **No.** | A hybrid ML-KEM handshake is future work. |

## Assumptions

- Contact codes are exchanged over any channel, and their authenticity is checked by comparing safety numbers in person.
- Tor protects network metadata only as well as Tor itself does.
- One process at a time per state file. This is enforced with a lock file (`<state>.lock`), because two processes on one profile would reuse ratchet state.

## Metadata that remains visible

- **To the relay:** the sender and recipient fingerprints of every packet, its size, and when it was sent.
- **On the wire:** the epoch, which is when the session's handshake started.
