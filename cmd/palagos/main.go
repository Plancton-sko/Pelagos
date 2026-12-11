// Command palagos is the Palagos client.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"

	"palagos/pkg/client"
	"palagos/pkg/identity"
)

const usage = `Usage: palagos [flags] <command>

Commands:
  id                    show your contact code and fingerprint
  add <name> <code>     add a contact from their contact code
  contacts              list contacts and their safety numbers
  chat <name>           chat with a contact in the terminal
  serve                 run in the background with the web UI and HTTP API

Relay mode (-relay) sends through a store-and-forward relay, so contacts need not be online at
the same time. Without -relay, the client runs in direct mode: it publishes an onion service
through Tor's control port and connects straight to each contact's address.

Set PALAGOS_PASSPHRASE to encrypt the state file. PALAGOS_RELAY sets the default for -relay.

Flags:
`

func main() {
	home, _ := os.UserHomeDir()
	cfg := client.Config{Passphrase: os.Getenv("PALAGOS_PASSPHRASE"), Logf: log.Printf}
	flag.StringVar(&cfg.State, "state", filepath.Join(home, ".palagos", "default.json"), "state file; use one per profile")
	flag.StringVar(&cfg.Relay, "relay", os.Getenv("PALAGOS_RELAY"), "relay address (host:port); empty for direct mode")
	flag.StringVar(&cfg.Socks, "socks", "127.0.0.1:9050", "Tor SOCKS5 proxy; empty connects without Tor (testing only)")
	flag.StringVar(&cfg.Listen, "listen", "127.0.0.1:0", "direct mode: local address for incoming peers")
	flag.StringVar(&cfg.Control, "tor-control", "127.0.0.1:9051", "direct mode: Tor control port; empty to not publish an onion service")
	flag.StringVar(&cfg.ControlPassword, "tor-password", "", "Tor control port password, if Tor requires one")
	httpAddr := flag.String("http", "127.0.0.1:4040", "serve: address of the web UI and API")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage); flag.PrintDefaults() }
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	n, err := client.Open(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch {
	case args[0] == "id":
		fmt.Printf("Fingerprint:  %s\nContact code: %s\n", n.Fingerprint(), n.Code())
		if cfg.Relay == "" {
			fmt.Println("\nDirect mode: the code includes your address once `palagos serve` or `palagos chat` has run.")
		}
	case args[0] == "add" && len(args) == 3:
		c, err := n.AddContact(args[1], args[2])
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Added %s. Compare this safety number with theirs, in person:\n  %s\n", c.Name, c.SafetyNumber)
	case args[0] == "contacts":
		for _, c := range n.Contacts() {
			fmt.Printf("%s\n  fingerprint:   %s\n  safety number: %s\n  session:       %v\n", c.Name, c.Fingerprint, c.SafetyNumber, c.Secure)
		}
	case args[0] == "chat" && len(args) == 2:
		chat(ctx, n, args[1])
	case args[0] == "serve":
		serve(ctx, n, *httpAddr)
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func chat(ctx context.Context, n *client.Node, name string) {
	fp, err := n.Find(name)
	if err != nil {
		log.Fatal(err)
	}
	history, _ := n.Messages(fp)
	for _, m := range history {
		show(name, m)
	}
	n.OnMessage = func(from identity.Fingerprint, _ string, m client.Message) {
		if from == fp {
			show(name, m)
		}
	}
	ctx, quit := context.WithCancel(ctx)
	go func() { // Ctrl+D quits; anything not yet delivered stays queued for the next run
		defer quit()
		for in := bufio.NewScanner(os.Stdin); in.Scan(); {
			if err := n.Send(fp, in.Text()); err != nil {
				log.Print(err)
			}
		}
		time.Sleep(time.Second)
	}()
	if err := n.Run(ctx); err != nil {
		log.Fatal(err)
	}
}

func show(name string, m client.Message) {
	if m.Out {
		name = "you"
	}
	fmt.Printf("[%s] %s: %s\n", m.At.Format("02/01 15:04"), name, printable(m.Text))
}

// printable neutralizes what a peer could use to rewrite the terminal: escape sequences, carriage
// returns and bidi overrides. Continuation lines are indented so they cannot pose as new messages.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) {
			return '\uFFFD'
		}
		return r
	}, s)
	return strings.ReplaceAll(s, "\n", "\n    ")
}

func serve(ctx context.Context, n *client.Node, addr string) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	token := rand.Text()
	srv := &http.Server{Handler: n.Handler(token), ReadHeaderTimeout: 10 * time.Second}
	context.AfterFunc(ctx, func() { srv.Close() })
	go srv.Serve(l)
	fmt.Printf("Web UI:    http://%s/#token=%s\nAPI token: %s\n", l.Addr(), token, token)
	if err := n.Run(ctx); err != nil {
		log.Fatal(err)
	}
}
