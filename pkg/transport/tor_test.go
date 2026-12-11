package transport

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeTor answers the control-port commands AddOnion uses and records them. It runs SAFECOOKIE
// with cookie.
func fakeTor(t *testing.T, methods string, cookie []byte) (addr string, commands chan string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	commands = make(chan string, 10)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for r := bufio.NewReader(c); ; {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSpace(line)
			commands <- line
			switch strings.Fields(line)[0] {
			case "PROTOCOLINFO":
				fmt.Fprintf(c, "250-PROTOCOLINFO 1\r\n250-AUTH %s\r\n250-VERSION Tor=\"0.4.8\"\r\n250 OK\r\n", methods)
			case "AUTHCHALLENGE":
				client, _ := hex.DecodeString(strings.Fields(line)[2])
				server := []byte("server nonce")
				h := hmac.New(sha256.New, []byte("Tor safe cookie authentication server-to-controller hash"))
				h.Write(append(append(append([]byte{}, cookie...), client...), server...))
				fmt.Fprintf(c, "250 AUTHCHALLENGE SERVERHASH=%x SERVERNONCE=%x\r\n", h.Sum(nil), server)
			case "ADD_ONION":
				fmt.Fprint(c, "250-ServiceID=abcdef\r\n250-PrivateKey=ED25519-V3:secret\r\n250 OK\r\n")
			default:
				fmt.Fprint(c, "250 OK\r\n")
			}
		}
	}()
	return l.Addr().String(), commands
}

func TestAddOnionWithSafeCookie(t *testing.T) {
	cookie := []byte(strings.Repeat("c", 32))
	path := filepath.Join(t.TempDir(), "cookie")
	os.WriteFile(path, cookie, 0o600)
	methods := fmt.Sprintf(`METHODS=COOKIE,SAFECOOKIE COOKIEFILE="%s"`, path)
	addr, commands := fakeTor(t, methods, cookie)

	onion, key, service, err := AddOnion(addr, "", 9090, "127.0.0.1:1234", "")
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if onion != "abcdef.onion:9090" || key != "ED25519-V3:secret" {
		t.Fatalf("got %q, %q", onion, key)
	}
	sent := strings.Join([]string{<-commands, <-commands, <-commands, <-commands}, "\n")
	if strings.Contains(sent, hex.EncodeToString(cookie)) || !strings.Contains(sent, "\nAUTHENTICATE ") ||
		!strings.HasSuffix(sent, "\nADD_ONION NEW:ED25519-V3 Port=9090,127.0.0.1:1234") {
		t.Fatalf("sent:\n%s", sent)
	}

	// A control port that does not know the cookie gets nothing.
	addr, commands = fakeTor(t, methods, make([]byte, 32))
	if _, _, _, err := AddOnion(addr, "", 9090, "127.0.0.1:1234", ""); err == nil {
		t.Fatal("authenticated to an impostor")
	}
	for range 2 {
		if got := <-commands; strings.HasPrefix(got, "AUTHENTICATE") {
			t.Fatalf("sent %q to an impostor", got)
		}
	}
}

func TestAddOnionReusesKey(t *testing.T) {
	addr, commands := fakeTor(t, "METHODS=NULL", nil)
	_, _, service, err := AddOnion(addr, "", 9090, "127.0.0.1:1", "ED25519-V3:old")
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	<-commands
	if got := <-commands; got != "AUTHENTICATE" {
		t.Fatalf("sent %q", got)
	}
	if got := <-commands; !strings.HasPrefix(got, "ADD_ONION ED25519-V3:old ") {
		t.Fatalf("sent %q", got)
	}
}
