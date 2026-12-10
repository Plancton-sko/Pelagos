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

while [ ! -s /var/lib/tor/palagos/hostname ]; do sleep 1; done
echo "Relay address: $(cat /var/lib/tor/palagos/hostname):9090"

exec palagos-server -addr 0.0.0.0:8080 -data /var/lib/palagos/mailbox.json
