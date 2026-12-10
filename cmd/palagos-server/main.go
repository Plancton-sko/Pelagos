// Command palagos-server runs the zero-trust store-and-forward relay.
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"palagos/pkg/relay"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address; point the Tor onion service here")
	data := flag.String("data", "", "file that keeps queued packets across restarts; empty keeps them in memory")
	flag.Parse()

	r, err := relay.New(*data)
	if err != nil {
		log.Fatal(err)
	}
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, func() { l.Close() })
	go r.Serve(l)
	log.Printf("relay listening on %s", l.Addr())
	if err := r.Maintain(ctx); err != nil {
		log.Fatal(err)
	}
}
