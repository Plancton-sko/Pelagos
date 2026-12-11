# Palagos — Secure P2P Messaging Engine

> *"Two people who have established trust should be able to communicate securely even if the infrastructure between them is hostile, compromised, monitored, censored, or completely controlled by an adversary."*

Palagos is an end-to-end encrypted messenger and reusable engine, written in Go. It combines:

- **Double Ratchet** (Signal specification) over X25519, HKDF/HMAC-SHA256 and ChaCha20-Poly1305: forward secrecy, post-compromise security, and messages that may arrive out of order.
- **Everything over Tor.** Peers' IP addresses stay hidden, and NAT does not matter.
- **Two modes.**
  - *Relay*: a zero-trust store-and-forward server (`.onion`, 72-hour mailbox, delivery acknowledgments), so contacts never need to be online at the same time.
  - *Direct*: each client publishes its own onion service and peers connect to each other, with no server at all.
- **Verification in person, without a camera.** Contacts exchange a contact code over any channel, then compare a 60-digit safety number.
- **One engine, every front end.** The CLI, the embedded web UI, an HTTP API with a token for native apps, and a C library (`libpalagos`) for Flutter, Swift, Kotlin or C++.
- **State encrypted at rest** (Argon2id + XChaCha20-Poly1305) when a passphrase is set.

## Quick start

Requirements: Go 1.25+, and Tor running locally (SOCKS on `127.0.0.1:9050`; direct mode also needs `ControlPort 9051`).

```bash
go build -o bin/palagos ./cmd/palagos
go build -o bin/palagos-server ./cmd/palagos-server

export PALAGOS_RELAY=xxxxxxxx.onion:9090   # your relay (see below)
export PALAGOS_PASSPHRASE='…'              # optional: encrypts ~/.palagos/default.json

bin/palagos id                     # your contact code: send it to your contact
bin/palagos add Bob <bob's code>   # prints the safety number: compare it with Bob's, in person
bin/palagos chat Bob               # chat in the terminal (Ctrl+D quits)
bin/palagos serve                  # or: web UI at the printed URL (it includes the token)
```

Each `-state` file is a separate profile: `bin/palagos -state ~/.palagos/work.json id`. A profile is used by one process at a time: while `serve` runs, add contacts through the web UI.

Without `PALAGOS_RELAY`/`-relay`, the client runs in **direct mode**. It publishes an onion service through Tor's control port, and its contact code then includes the `.onion` address. Run `serve` or `chat` once before `id` so that the code shows it.

## Relay on a home server (Coolify / Docker)

`docker-compose.yml` runs the relay behind its own Tor. The onion service key and the queued packets live in volumes, so the address and the mailbox survive redeploys.

1. In Coolify: **New Resource → Public Repository** with this repository, build pack **Docker Compose**, then **Deploy**.
2. In the logs: `Relay address: xxxxxxxx.onion:9090`. Give that address to your users as `-relay` / `PALAGOS_RELAY`.

The relay never sees keys or plaintext; [threat-model.md](docs/threat-model.md) lists the metadata it does see.

## Native apps

```bash
go build -buildmode=c-shared -o libpalagos.so ./pkg/bridge   # .dll / .dylib / Android .so via GOOS/GOARCH
```

`Palagos_Start('{"State": "...", "Relay": "...", "Socks": "127.0.0.1:9050"}')` returns `{"url", "token"}`. The app then uses the HTTP API below with `Authorization: Bearer <token>`.

| Request | Body → Response |
|---|---|
| `GET /api/me` | → `{code, fingerprint}` |
| `GET /api/contacts` | → `[{fingerprint, name, address, safety_number, secure, last}]` |
| `POST /api/contacts` | `{name, code}` → contact |
| `GET /api/contacts/{fp}/messages` | → `[{out, text, at, sent}]` |
| `POST /api/contacts/{fp}/messages` | `{text}` |

## Layout

```text
cmd/palagos/          CLI: id, add, contacts, chat, serve
cmd/palagos-server/   relay server
pkg/crypto/           Double Ratchet
pkg/identity/         fingerprints, contact codes, safety numbers
pkg/protocol/         wire format, signed handshake, sessions
pkg/transport/        framing, Tor SOCKS5, onion services
pkg/relay/            relay server and client login
pkg/client/           engine (Node), HTTP API, web UI
pkg/bridge/           C library for native apps
internal/fsutil/      durable atomic writes, profile lock
tests/                end-to-end tests: real relay, real clients
scripts/check.sh      full verification sequence (see Tests)
docs/                 architecture, protocol, cryptography, math, threat model, ADRs
```

## Tests

`scripts/check.sh` runs the full verification sequence. A stage whose tool is missing (Tor, Docker, a C compiler) is reported as SKIP, not as a failure.

```bash
scripts/check.sh                        # everything available on this machine
TOR=/path/to/tor scripts/check.sh       # include real onion services (tor need not be installed)
FUZZTIME=1m scripts/check.sh            # fuzz longer (default 10s)
go test -race ./...                     # Go tests only
```

| Stage | What it proves |
|---|---|
| 1. Static | `gofmt`, `go vet`, `go mod verify` |
| 2. Go tests (`-race`) | Ratchet: either side sends first, out-of-order, forgery/replay leave the state intact, persistence. Handshake forgeries rejected. Engine: retransmitted Init, crossed handshakes, peer reinstall, no key reuse after a crash, strangers dropped. Relay: at-least-once delivery, restart, limits, spoofed senders and logins. End to end: clients never online together, direct mode, encrypted state, the whole API. |
| 3. Fuzzing | `Parse` and `Accept` never panic on arbitrary input |
| 4. Builds | CLI and relay; cross-compiles for linux/arm64, android/arm64, windows/amd64 and darwin/arm64; `libpalagos.so` |
| 5. CLI | `id`, `add`, `contacts`, `chat` between two profiles never online together, across a relay restart; encrypted state file |
| 6. HTTP API | A profile in use is locked against a second process; token required, UI served with CSP, a conversation driven only through the API, matching safety numbers |
| 7. C library | A C program loads `libpalagos.so`, `Palagos_Start` serves the API |
| 8. Direct mode | Two clients converse with no relay |
| 9. Real Tor | Relay behind an onion service, then direct mode between two onion services created through the control port (SAFECOOKIE authentication) |
| 10. Docker | `docker build` |

Last full run (2026-12-10, after the security review in [ADR 0005](docs/decisions/0005-security-review.md), Tor 0.4.9.18): every stage passed except Docker, skipped because the daemon was not running.

## Documentation

| Document | Contents |
|---|---|
| [architecture.md](docs/architecture.md) | Packages and how a message travels |
| [protocol.md](docs/protocol.md) | Wire format, handshake, relay protocol, state file |
| [cryptography.md](docs/cryptography.md) | Constructions used and why |
| [math.md](docs/math.md) | The math behind each construction |
| [threat-model.md](docs/threat-model.md) | What is and is not protected |
| [decisions/](docs/decisions/) | Architecture decision records |
