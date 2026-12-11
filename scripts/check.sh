#!/usr/bin/env bash
# Full verification sequence: static checks, Go tests, fuzzing, builds, then the real binaries
# talking to each other (CLI, HTTP API, C library), over local TCP and, when Tor is available,
# over real onion services. Optional stages are skipped, not failed, when their tool is missing.
#
#   scripts/check.sh                 # TOR=/path/to/tor to use a tor binary outside PATH
#   FUZZTIME=1m scripts/check.sh     # longer fuzzing (default 10s)
set -euo pipefail
cd "$(dirname "$0")/.."
export PALAGOS_RELAY_KEY=check-relay-key # every relay and client below uses it

TMP=$(mktemp -d)
PIDS=()
cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
	rm -rf "${TMP:?}"
}
trap cleanup EXIT

stage() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
pass() { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
skip() { printf '  \033[33mSKIP\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; exit 1; }

# wait_for SECONDS DESCRIPTION COMMAND...: retry COMMAND until it succeeds.
wait_for() {
	local deadline=$((SECONDS + $1)) what=$2
	shift 2
	until "$@" >/dev/null 2>&1; do
		((SECONDS < deadline)) || fail "timed out after waiting for $what"
		sleep 1
	done
}

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
bg() { "$@" & PIDS+=($!); }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

# serve NAME ARGS...: run `palagos serve` for profile NAME; sets PORT_<NAME> and TOKEN_<NAME>.
serve() {
	local name=$1 port
	shift
	port=$(free_port)
	bg "$TMP/palagos" -state "$TMP/$name.json" -http "127.0.0.1:$port" "$@" serve >"$TMP/$name.log" 2>&1
	wait_for 20 "$name to start" grep -q 'API token' "$TMP/$name.log"
	printf -v "PORT_$name" %s "$port"
	printf -v "TOKEN_$name" %s "$(awk '/API token/{print $3}' "$TMP/$name.log")"
}

# api NAME METHOD PATH [BODY]
api() {
	local port token
	port=PORT_$1 token=TOKEN_$1
	curl -sf -X "$2" -H "Authorization: Bearer ${!token}" ${4:+-d "$4"} "http://127.0.0.1:${!port}/api$3"
}

has_message() { # has_message NAME FROM_FINGERPRINT TEXT
	api "$1" GET "/contacts/$2/messages" | grep -qF "\"text\":\"$3\""
}

all_sent() { # all_sent NAME PEER_FINGERPRINT
	api "$1" GET "/contacts/$2/messages" | json 'all(m["sent"] for m in d if m["out"])' | grep -q True
}

# conversation A B TIMEOUT: A and B, already serving, exchange codes and messages via the API.
conversation() {
	local a=$1 b=$2 timeout=$3 code_a code_b fp_a fp_b
	code_a=$(api "$a" GET /me | json 'd["code"]') fp_a=$(api "$a" GET /me | json 'd["fingerprint"]')
	code_b=$(api "$b" GET /me | json 'd["code"]') fp_b=$(api "$b" GET /me | json 'd["fingerprint"]')
	api "$a" POST /contacts "{\"name\":\"$b\",\"code\":\"$code_b\"}" >/dev/null
	api "$b" POST /contacts "{\"name\":\"$a\",\"code\":\"$code_a\"}" >/dev/null
	api "$a" POST "/contacts/$fp_b/messages" "{\"text\":\"ping from $a\"}" >/dev/null
	wait_for "$timeout" "$b to receive $a's message" has_message "$b" "$fp_a" "ping from $a"
	api "$b" POST "/contacts/$fp_a/messages" "{\"text\":\"pong from $b\"}" >/dev/null
	wait_for "$timeout" "$a to receive $b's reply" has_message "$a" "$fp_b" "pong from $b"
	wait_for "$timeout" "$a's messages to be marked sent" all_sent "$a" "$fp_b"
	local sn_a sn_b
	sn_a=$(api "$a" GET /contacts | json 'd[0]["safety_number"]')
	sn_b=$(api "$b" GET /contacts | json 'd[0]["safety_number"]')
	[[ $sn_a == "$sn_b" ]] || fail "safety numbers differ: $sn_a / $sn_b"
}

stage "1. Static checks"
[[ -z $(gofmt -l cmd pkg tests) ]] || fail "gofmt: $(gofmt -l cmd pkg tests)"
go vet ./... && go mod verify >/dev/null
pass "gofmt, go vet, go mod verify"

stage "2. Unit and end-to-end tests (race detector)"
go test -race -count=1 ./... | grep -v 'no test files'
pass "go test -race ./..."

stage "3. Fuzzing the packet parser and handshake"
go test -run='^$' -fuzz=FuzzParse -fuzztime="${FUZZTIME:-10s}" ./pkg/protocol >"$TMP/fuzz.log" 2>&1 || { cat "$TMP/fuzz.log"; fail "fuzzing"; }
pass "FuzzParse for ${FUZZTIME:-10s}: $(grep -o 'execs: [0-9]*' "$TMP/fuzz.log" | tail -1)"

stage "4. Builds"
go build -o "$TMP/palagos" ./cmd/palagos
go build -o "$TMP/palagos-server" ./cmd/palagos-server
pass "palagos, palagos-server"
for target in linux/arm64 android/arm64 windows/amd64 darwin/arm64; do
	GOOS=${target%/*} GOARCH=${target#*/} go build -o /dev/null ./cmd/palagos ./cmd/palagos-server
done
pass "cross-compiled for linux/arm64, android/arm64, windows/amd64, darwin/arm64"
if command -v cc >/dev/null; then
	go build -buildmode=c-shared -o "$TMP/libpalagos.so" ./pkg/bridge
	pass "libpalagos.so (c-shared)"
else
	skip "libpalagos.so: no C compiler"
fi
for target in windows/amd64 darwin/arm64; do
	GOOS=${target%/*} GOARCH=${target#*/} go build -o /dev/null ./cmd/palagos-gui
done
if pkg-config --exists gtk+-3.0 webkit2gtk-4.1 2>/dev/null; then
	go build -o "$TMP/palagos-gui" ./cmd/palagos-gui
	pass "palagos-gui (GTK/WebKitGTK window; browser fallback for windows/amd64, darwin/arm64)"
else
	skip "palagos-gui on Linux: needs gtk+-3.0 and webkit2gtk-4.1 development files"
fi

stage "5. CLI over a local relay"
RELAY_PORT=$(free_port)
bg "$TMP/palagos-server" -addr "127.0.0.1:$RELAY_PORT" -data "$TMP/mailbox.json" >"$TMP/relay.log" 2>&1
RELAY_PID=$!
wait_for 10 "the relay" grep -q listening "$TMP/relay.log"
cli() { "$TMP/palagos" -socks= -relay "127.0.0.1:$RELAY_PORT" -state "$TMP/cli-$1.json" "${@:2}"; }
CODE_ALICE=$(cli alice id | awk '/code/{print $3}')
CODE_BOB=$(cli bob id | awk '/code/{print $3}')
cli alice add Bob "$CODE_BOB" | grep -q 'safety number' || fail "add"
cli bob add Alice "$CODE_ALICE" >/dev/null
cli alice contacts | grep -q '^Bob$' || fail "contacts"
cli alice add Self "$CODE_ALICE" 2>/dev/null && fail "adding your own code should fail"
pass "id, add, contacts"

echo "hello from the terminal" | cli alice chat bob >/dev/null 2>&1 # Bob is offline
kill "$RELAY_PID" && wait "$RELAY_PID" 2>/dev/null || true # the relay restarts with the Init queued
bg "$TMP/palagos-server" -addr "127.0.0.1:$RELAY_PORT" -data "$TMP/mailbox.json" >>"$TMP/relay.log" 2>&1
sleep 0.5
(sleep 2; echo "hi alice") | cli bob chat alice >"$TMP/bob-chat.log" 2>&1 # answers the handshake, replies
(sleep 2) | cli alice chat bob >"$TMP/alice-chat.log" 2>&1                    # gets the session, sends, receives
grep -q 'bob: hi alice' "$TMP/alice-chat.log" || fail "alice did not receive bob's reply: $(cat "$TMP/alice-chat.log")"
(sleep 2) | cli bob chat alice >"$TMP/bob-chat.log" 2>&1
grep -q 'alice: hello from the terminal' "$TMP/bob-chat.log" || fail "bob did not receive alice's message: $(cat "$TMP/bob-chat.log")"
pass "chat between two clients never online together, across a relay restart"

PALAGOS_PASSPHRASE=secret "$TMP/palagos" -state "$TMP/enc.json" id >/dev/null
grep -q PALAGOS1 "$TMP/enc.json" || fail "state file not encrypted"
PALAGOS_PASSPHRASE=wrong "$TMP/palagos" -state "$TMP/enc.json" id >/dev/null 2>&1 && fail "wrong passphrase accepted"
PALAGOS_PASSPHRASE=secret "$TMP/palagos" -state "$TMP/enc.json" id >/dev/null
[[ $(stat -c %a "$TMP/enc.json") == 600 ]] || fail "state file permissions"
pass "encrypted state file (0600, wrong passphrase rejected)"

stage "6. HTTP API and web UI"
serve web1 -socks= -relay "127.0.0.1:$RELAY_PORT"
serve web2 -socks= -relay "127.0.0.1:$RELAY_PORT"
"$TMP/palagos" -state "$TMP/web1.json" id >/dev/null 2>&1 && fail "a second process opened a profile in use"
pass "a profile in use is locked against a second process"
[[ $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT_web1/api/me") == 401 ]] || fail "API without token"
curl -sf "http://127.0.0.1:$PORT_web1/" | grep -q '<title>Palagos</title>' || fail "web UI"
curl -sI "http://127.0.0.1:$PORT_web1/" | grep -qi 'content-security-policy' || fail "CSP header"
conversation web1 web2 20
pass "token required, UI served with CSP, conversation through the API"
PALAGOS_RELAY_KEY=wrong serve web3 -socks= -relay "127.0.0.1:$RELAY_PORT"
wait_for 20 "a wrong relay key to be reported" sh -c "curl -sf -H 'Authorization: Bearer $TOKEN_web3' http://127.0.0.1:$PORT_web3/api/me | grep -q 'wrong relay key'"
pass "a relay with an access key refuses clients without it, and the API reports why"

stage "7. Web UI in a real browser"
if command -v firefox >/dev/null && command -v node >/dev/null; then
	serve ui1 -socks= -relay "127.0.0.1:$RELAY_PORT"
	serve ui2 -socks= -relay "127.0.0.1:$RELAY_PORT"
	node scripts/ui_test.mjs "http://127.0.0.1:$PORT_ui1/#token=$TOKEN_ui1" "http://127.0.0.1:$PORT_ui2" "$TOKEN_ui2" ||
		fail "web UI in Firefox"
else
	skip "needs firefox and node"
fi

stage "8. C library (native apps)"
if [[ -f $TMP/libpalagos.so ]]; then
	cat >"$TMP/host.c" <<-'EOF'
		#include <stdio.h>
		#include "libpalagos.h"
		int main(int argc, char **argv) {
			char *r = Palagos_Start(argv[1]);
			printf("%s\n", r);
			fflush(stdout);
			Palagos_Free(r);
			getchar(); /* run until stdin closes */
			Palagos_Stop();
			return 0;
		}
	EOF
	cc -o "$TMP/host" "$TMP/host.c" -I"$TMP" -L"$TMP" -lpalagos -Wl,-rpath,"$TMP"
	mkfifo "$TMP/host.in"
	bg sh -c "exec '$TMP/host' '{\"State\":\"$TMP/lib.json\",\"Relay\":\"127.0.0.1:$RELAY_PORT\"}' <'$TMP/host.in' >'$TMP/host.out'"
	exec 3>"$TMP/host.in"
	wait_for 10 "the library to start" grep -q url "$TMP/host.out"
	URL=$(json 'd["url"]' <"$TMP/host.out") TOKEN=$(json 'd["token"]' <"$TMP/host.out")
	curl -sf -H "Authorization: Bearer $TOKEN" "$URL/api/me" | grep -q fingerprint || fail "library API"
	exec 3>&-
	pass "Palagos_Start serves the API ($URL), Palagos_Stop on exit"
else
	skip "no libpalagos.so"
fi

stage "9. Direct peer-to-peer mode, local"
serve direct1 -socks= -tor-control=
serve direct2 -socks= -tor-control=
conversation direct1 direct2 20
pass "conversation without a relay"

stage "10. Real Tor: onion relay and onion peers"
TOR=${TOR:-$(command -v tor || true)}
if [[ -n $TOR ]]; then
	SOCKS=$(free_port) CONTROL=$(free_port) TOR_RELAY_PORT=$(free_port)
	mkdir -m 700 "$TMP/tor"
	cat >"$TMP/torrc" <<-EOF
		DataDirectory $TMP/tor
		SocksPort 127.0.0.1:$SOCKS
		ControlPort 127.0.0.1:$CONTROL
		CookieAuthentication 1
		HiddenServiceDir $TMP/tor/relay
		HiddenServicePort 9090 127.0.0.1:$TOR_RELAY_PORT
		Log notice file $TMP/tor.log
	EOF
	bg env LD_LIBRARY_PATH="$(dirname "$TOR")" "$TOR" -f "$TMP/torrc" --quiet
	wait_for 180 "Tor to bootstrap" grep -q 'Bootstrapped 100%' "$TMP/tor.log"
	pass "Tor bootstrapped"
	bg "$TMP/palagos-server" -addr "127.0.0.1:$TOR_RELAY_PORT" >"$TMP/tor-relay.log" 2>&1
	ONION=$(cat "$TMP/tor/relay/hostname"):9090
	serve onion1 -socks "127.0.0.1:$SOCKS" -relay "$ONION"
	serve onion2 -socks "127.0.0.1:$SOCKS" -relay "$ONION"
	wait_for 300 "both clients to reach the relay at $ONION" sh -c \
		"[ \$(grep -c 'relay: connected' '$TMP/onion1.log' '$TMP/onion2.log' | awk -F: '{s+=\$2} END{print s}') -ge 2 ]"
	conversation onion1 onion2 180
	pass "relay mode through $ONION"

	serve tordirect1 -socks "127.0.0.1:$SOCKS" -tor-control "127.0.0.1:$CONTROL"
	serve tordirect2 -socks "127.0.0.1:$SOCKS" -tor-control "127.0.0.1:$CONTROL"
	api tordirect1 GET /me | json 'd["code"]' | grep -q '\.onion:9090$' || fail "direct-mode code has no onion address"
	conversation tordirect1 tordirect2 300
	pass "direct mode between two onion services (SAFECOOKIE auth via PROTOCOLINFO)"
else
	skip "no tor binary (set TOR=/path/to/tor)"
fi

stage "11. Docker image"
if docker info >/dev/null 2>&1; then
	docker build -q -t palagos-relay-check . >/dev/null
	pass "docker build"
else
	skip "Docker daemon not available"
fi

printf '\n\033[32mAll stages passed.\033[0m\n'
