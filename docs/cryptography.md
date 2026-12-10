# Palagos Cryptography

Palagos uses only standard constructions, through Go's standard library and `golang.org/x/crypto`. The math behind each one is in [math.md](math.md).

| Purpose | Construction | Code |
|---|---|---|
| Identity | Ed25519 key per device, derived from a 32-byte seed in the state file | `pkg/client` |
| Addressing | Fingerprint = SHA-256(identity public key) | `pkg/identity` |
| Contact verification | 60-digit safety number, two independent 30-digit halves (math.md §7) | `pkg/identity` |
| Handshake | Ephemeral X25519 keys signed with Ed25519, over the packet prefix | `pkg/protocol` |
| Key evolution | Double Ratchet (Signal specification): HKDF-SHA256 root KDF, HMAC-SHA256 chain KDF | `pkg/crypto` |
| Message encryption | ChaCha20-Poly1305, one key per message, packet prefix and ratchet header as associated data | `pkg/crypto` |
| Replay protection | Message keys are used once and deleted; transactional decryption | `pkg/crypto` |
| Relay login | Ed25519 signature over a fresh 32-byte challenge | `pkg/relay` |
| State at rest | Argon2id → XChaCha20-Poly1305 (optional, `PALAGOS_PASSPHRASE`) | `pkg/client` |
| API access | 128-bit random bearer token, constant-time comparison | `pkg/client` |

## Choices worth knowing

- **No signatures on messages.** Only the handshake is signed. Messages are authenticated by the AEAD, which keeps conversations deniable, as in Signal.
- **Constant nonce.** Every message key encrypts exactly one message, so a fixed nonce is safe and saves 24 bytes per packet.
- **Transactional decryption.** The ratchet works on a copy of its state and keeps it only if the tag verifies. Before this, one corrupted packet broke a session for good.
- **No in-memory zeroization.** Go's garbage collector copies memory, and the ratchet state is saved to disk anyway, so zeroizing buffers did not protect anything. Protection at rest comes from encrypting the state file.
- **Safety numbers replace PIN pairing.** The PIN-encrypted payload of the earlier version could be opened by trying all 10⁶ PINs offline in well under a second, and it only carried one side's key.

## Not covered

- **Post-quantum security.** X25519 and Ed25519 fall to Shor's algorithm. A hybrid ML-KEM handshake would address this.
- **Metadata about who talks to whom, as seen by the relay.** See [threat-model.md](threat-model.md).
