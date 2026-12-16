# Palagos — Secure P2P Messaging Engine

> *"Two people who have established trust should be able to communicate securely even if the infrastructure between them is hostile, compromised, monitored, censored, or completely controlled by an adversary."*

Palagos is an end-to-end encrypted messenger and reusable engine, written in Go. It combines:

- **Double Ratchet** (Signal specification) over X25519, HKDF/HMAC-SHA256 and ChaCha20-Poly1305: forward secrecy, post-compromise security, and messages that may arrive out of order.
- **Everything over Tor.** Peers' IP addresses stay hidden, and NAT does not matter.
- **Two modes.**
  - *Relay*: a zero-trust store-and-forward server (`.onion`, 72-hour mailbox, delivery acknowledgments), so contacts never need to be online at the same time.
  - *Direct*: each client publishes its own onion service and peers connect to each other, with no server at all.
- **Verification in person, without a camera.** Contacts exchange a contact code over any channel, then compare a 60-digit safety number.
- **One engine, every front end.** A desktop app (`palagos-gui`), the CLI, the web UI, an HTTP API with a token for native apps, and a C library (`libpalagos`) for Flutter, Swift, Kotlin or C++.
- **State encrypted at rest** (Argon2id + XChaCha20-Poly1305) when a passphrase is set.

## Desktop app

```bash
go build -o bin/palagos-gui ./cmd/palagos-gui   # Linux: needs GTK 3 and WebKitGTK 4.1 (webkit2gtk-4.1)
bin/palagos-gui
```

A window with your conversations: add contacts, compare safety numbers, and choose the relay (address and access key) under **Conexão**; the choice is saved in the profile. An encrypted profile asks for its passphrase in the window. The web view keeps nothing on disk. On Windows and macOS the same app opens in the default browser for now. It takes the same flags as `palagos`.

## Quick start (command line)

Requirements: Go 1.25+, and Tor running locally (SOCKS on `127.0.0.1:9050`; direct mode also needs `ControlPort 9051`).

```bash
go build -o bin/palagos ./cmd/palagos
go build -o bin/palagos-server ./cmd/palagos-server

export PALAGOS_RELAY=xxxxxxxx.onion:9090   # your relay (see below)
export PALAGOS_RELAY_KEY='…'               # the relay's access key, from its logs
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
2. In the logs: `Relay address: xxxxxxxx.onion:9090` and `Relay key: …`. Give both to your users (in the app under **Conexão**, or as `PALAGOS_RELAY` and `PALAGOS_RELAY_KEY`).

The key is generated on first start and kept in the data volume; only clients that know it can log in. Set `PALAGOS_RELAY_KEY` in the compose file to choose it, or to `""` for an open relay. Each user's mailbox accepts packets only from their contacts; anyone else can only leave a first handshake, which waits until the user adds them. In the container, Tor and the relay run unprivileged, and the container stops (so Docker restarts it) if either exits.

The relay never sees keys or plaintext; [threat-model.md](docs/threat-model.md) lists the metadata it does see.

## Native apps

```bash
go build -buildmode=c-shared -o libpalagos.so ./pkg/bridge   # .dll / .dylib / Android .so via GOOS/GOARCH
```

`Palagos_Start('{"State": "...", "Relay": "...", "Socks": "127.0.0.1:9050"}')` returns `{"url", "token"}`. The app then uses the HTTP API below with `Authorization: Bearer <token>`.

| Request | Body → Response |
|---|---|
| `GET /api/me` | → `{code, fingerprint, status: {mode, relay, online, error}}` |
| `POST /api/settings` | `{relay, relay_key}`: relay `""` for direct mode; `relay_key` null keeps the current key |
| `GET /api/contacts` | → `[{fingerprint, name, address, safety_number, secure, received, last}]` |
| `POST /api/contacts` | `{name, code}` → contact |
| `GET /api/contacts/{fp}/messages` | → `[{out, text, at, sent}]` |
| `POST /api/contacts/{fp}/messages` | `{text}` |

## Layout

```text
cmd/palagos/          CLI: id, add, contacts, chat, serve
cmd/palagos-gui/      desktop app: the web UI in a native window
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
scripts/ui_test.mjs   drives the web UI in headless Firefox
scripts/release.sh    release binaries and their SHA256SUMS, in dist/
.github/workflows/    CI: scripts/check.sh on every push; with real Tor daily and on pull requests
docs/                 architecture, protocol, cryptography, math, threat model, ADRs
```

## Tests

`scripts/check.sh` runs the full verification sequence. A stage whose tool is missing (Tor, Docker, a C compiler) is reported as SKIP, not as a failure.

```bash
scripts/check.sh                        # everything available on this machine
TOR=/path/to/tor scripts/check.sh       # include real onion services (tor need not be installed)
FUZZTIME=1m scripts/check.sh            # fuzz longer (default 10s)
SKIP_TOR=1 scripts/check.sh             # leave out the real-Tor stage
go test -race ./...                     # Go tests only
```

| Stage | What it proves |
|---|---|
| 1. Static | `gofmt`, `go vet`, `go mod verify` |
| 2. Go tests (`-race`) | Ratchet: either side sends first, out-of-order, forgery/replay leave the state intact, no forgery before the first message, persistence. Handshake forgeries rejected. Engine: retransmitted Init, crossed handshakes, peer reinstall, no key reuse after a crash, refused packets resent identical, offline retries, profile lock. Relay: receipts only once on disk, at-least-once delivery, restart, nothing delivered before the connection's allow list, strangers' handshakes held until they are added (and only signed ones), separate shares for contacts and strangers under a flood of 500 identities, quotas, rate limit, expiry sparing packets in flight, spoofed senders, logins and access key. End to end: a first message sent before the recipient has added its sender, clients never online together, direct mode, encrypted state, unlocking from the UI, relay settings, the whole API. |
| 3. Fuzzing | `Parse` and `Accept` never panic on arbitrary input; the relay's `route` neither panics nor breaks its space accounting |
| 4. Builds | CLI and relay; `scripts/release.sh` builds every release binary (linux, android, windows, darwin) and its checksum verifies; `libpalagos.so`; `palagos-gui` |
| 5. CLI | `id`, `add`, `contacts`, `chat` between two profiles never online together, across a relay restart; encrypted state file |
| 6. HTTP API | A profile in use is locked against a second process; token required, UI served with CSP, a conversation driven only through the API, matching safety numbers; a wrong relay key is reported |
| 7. Web UI | Headless Firefox adds a contact, sends with Enter, sees replies and sent marks, shows hostile HTML as text, matching safety number, narrow layout |
| 8. C library | A C program loads `libpalagos.so`, `Palagos_Start` serves the API |
| 9. Direct mode | Two clients converse with no relay |
| 10. Real Tor | Relay behind an onion service, then direct mode between two onion services created through the control port (SAFECOOKIE authentication) |
| 11. Docker | `docker build`; volumes left owned by root are handed over with the same address and key; Tor and the relay run as `palagos`; the health check passes; `docker stop` is clean; the container exits when Tor dies |

Last full run (2026-12-16, with the relay rules of [ADR 0007](docs/decisions/0007-strangers-held-and-relay-limits.md), Tor 0.4.9.18): every stage passed except Docker, skipped because the daemon was not running; the container checks of stage 11 have not run yet. The desktop window was last checked by hand on 2026-12-10, in WebKitGTK 2.54: conversation list and passphrase screen.

The CI workflow (`.github/workflows/check.yml`) runs `scripts/check.sh` with `SKIP_TOR=1` on every push, using the oldest Go version in `go.mod`, plus `govulncheck`; a second job includes real Tor, on pull requests and once a day.

## Releases

Binaries are not kept in the repository. `scripts/release.sh <version>` builds them into `dist/` with `SHA256SUMS` and prints the `gh release create` command that publishes them as a GitHub release.

## Documentation

| Document | Contents |
|---|---|
| [architecture.md](docs/architecture.md) | Packages and how a message travels |
| [protocol.md](docs/protocol.md) | Wire format, handshake, relay protocol, state file |
| [cryptography.md](docs/cryptography.md) | Constructions used and why |
| [math.md](docs/math.md) | The math behind each construction |
| [threat-model.md](docs/threat-model.md) | What is and is not protected |
| [decisions/](docs/decisions/) | Architecture decision records |
