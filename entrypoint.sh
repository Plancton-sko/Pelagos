#!/bin/sh
# Runs Tor with an onion service in front of the relay. The service key lives in the
# /var/lib/tor volume, so the .onion address survives restarts and redeploys.
set -e
mkdir -p /var/lib/tor/palagos /var/lib/palagos
chmod 700 /var/lib/tor /var/lib/tor/palagos

cat > /etc/tor/torrc <<EOF
DataDirectory /var/lib/tor
HiddenServiceDir /var/lib/tor/palagos
HiddenServicePort 9090 127.0.0.1:8080
SocksPort 0
EOF
tor -f /etc/tor/torrc --quiet &

# Access key: generated once and kept in the data volume, unless PALAGOS_RELAY_KEY is set
# (set it to "" for an open relay that anyone may use).
if [ -z "${PALAGOS_RELAY_KEY+set}" ]; then
	[ -s /var/lib/palagos/relay.key ] || (umask 077; head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' > /var/lib/palagos/relay.key)
	export PALAGOS_RELAY_KEY="$(cat /var/lib/palagos/relay.key)"
fi

while [ ! -s /var/lib/tor/palagos/hostname ]; do sleep 1; done
echo "Relay address: $(cat /var/lib/tor/palagos/hostname):9090"
echo "Relay key:     ${PALAGOS_RELAY_KEY:-(none: open relay)}"

exec palagos-server -addr 0.0.0.0:8080 -data /var/lib/palagos/mailbox.json
