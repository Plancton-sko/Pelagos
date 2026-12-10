package transport

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/textproto"
	"os"
	"strconv"
	"strings"
)

// AddOnion publishes a v3 onion service that forwards port to target, through Tor's control port.
// key is "" to create a new service, or the key returned by an earlier call so the .onion address
// survives restarts. The service lives until the returned Closer is closed.
func AddOnion(control, password string, port int, target, key string) (onion, newKey string, _ io.Closer, err error) {
	tc, err := textproto.Dial("tcp", control)
	if err != nil {
		return "", "", nil, fmt.Errorf("tor: %w", err)
	}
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
	case strings.Contains(info, "COOKIEFILE="):
		_, path, _ := strings.Cut(info, `COOKIEFILE="`)
		path, _, _ = strings.Cut(path, `"`)
		cookie, err := os.ReadFile(path)
		if err != nil {
			return "", "", nil, fmt.Errorf("tor: %w", err)
		}
		auth += " " + hex.EncodeToString(cookie)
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
	return onion, newKey, tc, nil
}
