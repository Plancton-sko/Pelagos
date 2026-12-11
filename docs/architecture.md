# Palagos Architecture

```text
 palagos CLI   palagos-gui window / browser   native app (Flutter / Swift / Kotlin / C++)
     │                  │ web UI                  │ libpalagos (pkg/bridge, c-shared)
     │                  └──── HTTP API + token ───┤
     ▼                                            ▼
┌─────────────────────────── pkg/client: Node ───────────────────────────┐
│ state file (identity, contacts, sessions, history; optionally encrypted)│
│ send queue · handshakes · receive · relay or direct networking          │
└──────────┬──────────────────────┬───────────────────────────┬──────────┘
           ▼                      ▼                           ▼
   pkg/protocol            pkg/identity                 pkg/transport
   packets, handshake,     fingerprints, contact        framing, Tor SOCKS5 dialing,
   sessions                codes, safety numbers        onion services (control port)
           │
           ▼
   pkg/crypto: Double Ratchet (X25519, HKDF, HMAC, XChaCha20-Poly1305)

   pkg/relay + cmd/palagos-server: zero-trust store-and-forward relay
```

## Packages

| Package | Responsibility |
|---|---|
| `pkg/crypto` | The Double Ratchet. Plain data, persisted as JSON. Decryption is transactional: state changes only when a message authenticates. |
| `pkg/identity` | What users see of keys: the fingerprint, the contact code (`<hex public key>[@address]`) and the safety number. |
| `pkg/protocol` | The wire format, the signed handshake (`Initiate` → `Accept` → `Complete`) and per-session `Seal`/`Open`. |
| `pkg/transport` | Length-prefixed frames over TCP; `Dial` goes through Tor's SOCKS5 proxy; `AddOnion` publishes an onion service through Tor's control port. |
| `pkg/relay` | The relay server, plus the client side of its login. |
| `pkg/client` | `Node`, the engine; `Handler`, the HTTP API and the embedded web UI. |
| `pkg/bridge` | C exports (`Palagos_Start`, `Palagos_Stop`, `Palagos_Free`) that run a `Node` and its HTTP API inside a native app. |
| `cmd/palagos-gui` | The desktop app: the engine and the web UI in a GTK/WebKitGTK window on Linux (the default browser elsewhere, for now). An encrypted profile is unlocked in the window (`client.Locked`). |
| `internal/fsutil` | Atomic, fsynced file replacement for the state file and the relay's mailboxes; the profile lock. |

## How a message travels

1. `Node.Send` appends the message to the history, unsent, and saves the state.
2. One sender goroutine (`flush`) handles every contact. If no session exists, it creates an Init and queues it. Once a session exists, it encrypts the unsent messages and writes them, then marks them sent. It retries every 30 seconds and whenever a connection comes up.
3. **Relay mode** writes to the single connection to the relay. **Direct mode** dials the contact's address, an onion service.
4. The recipient's `receive` parses the packet, drops it if the sender is not a contact, handles Init/Resp/Data, saves the state and only then acknowledges the packet to the relay.

## One interface for all front ends

The CLI calls `Node` directly. The web UI and native apps use the same HTTP API (`Node.Handler`), protected by a random bearer token. `palagos serve` prints the token; `Palagos_Start` returns it.
