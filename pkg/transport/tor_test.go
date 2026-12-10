package transport

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeTor answers the control-port commands AddOnion uses and records them.
func fakeTor(t *testing.T, methods string) (addr string, commands chan string) {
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
			case "ADD_ONION":
				fmt.Fprint(c, "250-ServiceID=abcdef\r\n250-PrivateKey=ED25519-V3:secret\r\n250 OK\r\n")
			default:
				fmt.Fprint(c, "250 OK\r\n")
			}
		}
	}()
	return l.Addr().String(), commands
}

func TestAddOnionWithCookie(t *testing.T) {
	cookie := filepath.Join(t.TempDir(), "cookie")
	os.WriteFile(cookie, []byte{0xca, 0xfe}, 0o600)
	addr, commands := fakeTor(t, fmt.Sprintf(`METHODS=COOKIE,SAFECOOKIE COOKIEFILE="%s"`, cookie))

	onion, key, service, err := AddOnion(addr, "", 9090, "127.0.0.1:1234", "")
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if onion != "abcdef.onion:9090" || key != "ED25519-V3:secret" {
		t.Fatalf("got %q, %q", onion, key)
	}
	for _, want := range []string{"PROTOCOLINFO 1", "AUTHENTICATE cafe", "ADD_ONION NEW:ED25519-V3 Port=9090,127.0.0.1:1234"} {
		if got := <-commands; got != want {
			t.Fatalf("sent %q, want %q", got, want)
		}
	}
}

func TestAddOnionReusesKey(t *testing.T) {
	addr, commands := fakeTor(t, "METHODS=NULL")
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
