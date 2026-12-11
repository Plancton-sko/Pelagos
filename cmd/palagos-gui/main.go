// Command palagos-gui is the Palagos desktop app: the engine and its web UI in a native window
// (GTK and WebKitGTK on Linux; elsewhere, for now, the default browser). It takes the same flags
// as palagos; the relay can also be chosen in the app. An encrypted profile asks for its
// passphrase in the window.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"palagos/pkg/client"
)

func main() {
	cfg := client.Flags(flag.CommandLine)
	cfg.Logf = log.Printf
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	token := rand.Text()
	start := func(passphrase string) (http.Handler, error) {
		c := *cfg
		if passphrase != "" {
			c.Passphrase = passphrase
		}
		n, err := client.Open(c)
		if err != nil {
			return nil, err
		}
		running.Add(1)
		go func() {
			defer running.Done()
			n.Run(ctx)
			n.Close()
		}()
		return n.Handler(token), nil
	}

	h, err := start("")
	if errors.Is(err, client.ErrPassphrase) {
		h = client.Locked(token, start)
	} else if err != nil {
		window("data:text/html;charset=utf-8," + url.PathEscape(fmt.Sprintf(
			`<body style="font:16px system-ui;padding:40px"><h2>Palagos could not open your profile</h2><p>%s</p>`, html.EscapeString(err.Error()))))
		os.Exit(1)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(l)
	window(fmt.Sprintf("http://%s/#token=%s", l.Addr(), token))
	srv.Close()
	cancel()
	running.Wait()
}
