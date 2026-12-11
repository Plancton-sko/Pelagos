package transport

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"
)

// AddOnion publishes a v3 onion service that forwards port to target, through Tor's control port.
// key is "" to create a new service, or the key returned by an earlier call so the .onion address
// survives restarts. The service lives until the returned Closer is closed.
func AddOnion(control, password string, port int, target, key string) (onion, newKey string, _ io.Closer, err error) {
	conn, err := net.DialTimeout("tcp", control, 30*time.Second)
	if err != nil {
		return "", "", nil, fmt.Errorf("tor: %w", err)
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	tc := textproto.NewConn(conn)
	defer func() {
		if err != nil {
			tc.Close()
		}
	}()
	cmd := func(line string) (string, error) {
		id, err := tc.Cmd("%s", line)
		if err != nil {
			return "", err
		}
		tc.StartResponse(id)
		defer tc.EndResponse(id)
		_, msg, err := tc.ReadResponse(250)
		return msg, err
	}

	// PROTOCOLINFO tells which authentication Tor accepts. Guessing instead fails, because Tor
	// closes the connection after the first failed AUTHENTICATE.
	info, err := cmd("PROTOCOLINFO 1")
	if err != nil {
		return "", "", nil, fmt.Errorf("tor: %w", err)
	}
	auth := "AUTHENTICATE"
	switch {
	case strings.Contains(info, "NULL"):
	case password != "":
		auth += " " + strconv.Quote(password)
	case strings.Contains(info, "SAFECOOKIE"):
		// Unlike COOKIE, SAFECOOKIE never reveals the cookie: Tor first proves it knows it, so a
		// process impersonating the control port learns nothing it could use against the real one.
		_, path, _ := strings.Cut(info, `COOKIEFILE="`)
		path, _, _ = strings.Cut(path, `"`)
		var proof string
		if proof, err = safeCookie(cmd, path); err != nil {
			return "", "", nil, fmt.Errorf("tor: %w", err)
		}
		auth += " " + proof
	}
	if _, err = cmd(auth); err != nil {
		return "", "", nil, fmt.Errorf("tor: authentication: %w", err)
	}

	if newKey = key; key == "" {
		key = "NEW:ED25519-V3"
	}
	reply, err := cmd(fmt.Sprintf("ADD_ONION %s Port=%d,%s", key, port, target))
	if err != nil {
		return "", "", nil, fmt.Errorf("tor: ADD_ONION: %w", err)
	}
	for _, line := range strings.Split(reply, "\n") {
		if v, ok := strings.CutPrefix(line, "ServiceID="); ok {
			onion = fmt.Sprintf("%s.onion:%d", v, port)
		} else if v, ok := strings.CutPrefix(line, "PrivateKey="); ok {
			newKey = v
		}
	}
	if onion == "" {
		return "", "", nil, fmt.Errorf("tor: ADD_ONION reply has no ServiceID")
	}
	conn.SetDeadline(time.Time{})
	return onion, newKey, tc, nil
}

// safeCookie runs AUTHCHALLENGE and returns the proof to send with AUTHENTICATE.
func safeCookie(cmd func(string) (string, error), path string) (string, error) {
	cookie, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if len(cookie) != 32 {
		return "", errors.New("bad cookie file")
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	reply, err := cmd("AUTHCHALLENGE SAFECOOKIE " + hex.EncodeToString(nonce))
	if err != nil {
		return "", err
	}
	field := func(name string) []byte {
		_, v, _ := strings.Cut(reply, name+"=")
		b, _ := hex.DecodeString(strings.Fields(v + " ")[0])
		return b
	}
	mac := func(key string) []byte {
		h := hmac.New(sha256.New, []byte("Tor safe cookie authentication "+key))
		h.Write(cookie)
		h.Write(nonce)
		h.Write(field("SERVERNONCE"))
		return h.Sum(nil)
	}
	if !hmac.Equal(field("SERVERHASH"), mac("server-to-controller hash")) {
		return "", errors.New("control port does not know the cookie")
	}
	return hex.EncodeToString(mac("controller-to-server hash")), nil
}
