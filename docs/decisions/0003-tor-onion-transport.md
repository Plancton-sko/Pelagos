# ADR 0003: Tor for Every Connection

## Context
Plain TCP reveals IP addresses and locations to observers and relays. Peers behind NAT cannot accept incoming connections.

## Decision
1. **Outgoing connections go through Tor's SOCKS5 proxy** (`-socks`, default `127.0.0.1:9050`), including connections to clearnet hosts. Name resolution happens inside Tor, so DNS does not leak. Dialing without Tor requires an explicit `-socks ""` and is meant for tests and trusted LANs.
2. **The relay** is published with `HiddenServiceDir` in `torrc`, inside its container. The service key lives in a volume, so the `.onion` address survives redeploys, and the relay itself does not need the control port.
3. **Clients in direct mode** publish an onion service through the control port (`ADD_ONION`). The service key is kept in the state file and reused, so a client's contact code stays valid across restarts. Authentication follows `PROTOCOLINFO`: NULL, then password, then SAFECOOKIE, which never sends the cookie itself and checks that the control port knows it first. Plain COOKIE is not used, as a process impersonating the control port could steal the cookie. Guessing does not work, because Tor closes the connection after the first failed `AUTHENTICATE`.

## Consequences
- IP addresses, locations and NAT are no longer issues.
- Clients need a running Tor; direct mode also needs Tor's control port.
- Latency is that of Tor circuits, typically a few hundred milliseconds or more.
