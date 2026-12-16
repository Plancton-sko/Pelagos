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
	"time"

	"palagos/pkg/relay"
	"palagos/pkg/transport"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address; point the Tor onion service here")
	data := flag.String("data", "", "file that keeps queued packets across restarts; empty keeps them in memory")
	probe := flag.String("probe", "", "check that a relay answers at this address, then exit: for health checks")
	flag.Parse()
	if *probe != "" {
		os.Exit(check(*probe))
	}

	r, err := relay.New(*data)
	if err != nil {
		log.Fatal(err)
	}
	if r.Key = []byte(os.Getenv("PALAGOS_RELAY_KEY")); len(r.Key) == 0 {
		log.Print("open relay: anyone may log in. Set PALAGOS_RELAY_KEY to admit only clients that know it.")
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

// check returns 0 if a relay at addr sends its login challenge within 5 seconds.
func check(addr string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := transport.Dial(ctx, addr, "")
	if err != nil {
		log.Print(err)
		return 1
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if challenge, err := c.Recv(); err != nil || len(challenge) != 32 {
		log.Printf("relay at %s did not answer: %v", addr, err)
		return 1
	}
	return 0
}
