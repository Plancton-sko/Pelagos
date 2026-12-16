#!/bin/sh
# Runs Tor, with an onion service in front of the relay, and the relay, both as the unprivileged
# user palagos. If either exits, the container stops, so that Docker restarts it. The onion
# service key lives in the /var/lib/tor volume, so the .onion address survives redeploys.
set -eu
tor=/var/lib/tor data=/var/lib/palagos
mkdir -p "$tor/palagos" "$data"
# Volumes from before the image dropped root belong to root: hand them over, once.
find "$tor" "$data" ! -user palagos -exec chown palagos:palagos {} +
chmod 700 "$tor" "$tor/palagos"

# Access key: generated once and kept in the data volume, unless PALAGOS_RELAY_KEY is set
# (set it to "" for an open relay that anyone may use).
if [ -z "${PALAGOS_RELAY_KEY+set}" ]; then
	[ -s "$data/relay.key" ] || su-exec palagos sh -c "umask 077
		head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' >'$data/relay.key.tmp'
		mv '$data/relay.key.tmp' '$data/relay.key'"
	PALAGOS_RELAY_KEY=$(cat "$data/relay.key")
	export PALAGOS_RELAY_KEY
fi

su-exec palagos tor -f /etc/tor/torrc --quiet &
tor_pid=$! relay_pid=
trap 'kill $tor_pid $relay_pid 2>/dev/null; wait || true; exit 0' TERM INT

waited=0
until [ -s "$tor/palagos/hostname" ]; do
	kill -0 $tor_pid 2>/dev/null || { echo "tor exited" >&2; exit 1; }
	[ $((waited += 1)) -le 120 ] || { echo "tor published no onion address in 120 s" >&2; kill $tor_pid; exit 1; }
	sleep 1
done
echo "Relay address: $(cat "$tor/palagos/hostname"):9090"
echo "Relay key:     ${PALAGOS_RELAY_KEY:-(none: open relay)}"

su-exec palagos palagos-server -addr 0.0.0.0:8080 -data "$data/mailbox.json" &
relay_pid=$!
while kill -0 $tor_pid 2>/dev/null && kill -0 $relay_pid 2>/dev/null; do sleep 5; done
echo "tor or the relay exited; stopping the container" >&2
kill $tor_pid $relay_pid 2>/dev/null || true
wait || true
exit 1
