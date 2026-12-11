// Package transport carries packets as length-prefixed frames over TCP, optionally through Tor.
package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/net/proxy"
)

// MaxFrame is the largest frame accepted, which bounds the memory a peer can make us allocate.
const MaxFrame = 64 << 10

// Frames other than packets. An empty frame is a keep-alive. Every packet is answered with a
// one-byte receipt: Accepted once the receiver has stored it durably, or Refused when it will not
// store it, in which case the sender keeps the packet and tries again later.
var (
	Accepted = []byte{1}
	Refused  = []byte{2}
)

// Conn is a framed connection. Send is safe for concurrent use; Recv must be called from one
// goroutine.
type Conn struct {
	net.Conn
	r  *bufio.Reader
	mu sync.Mutex
}

// NewConn frames an established connection.
func NewConn(c net.Conn) *Conn { return &Conn{Conn: c, r: bufio.NewReader(c)} }

// Send writes one frame: a 4-byte big-endian length, then the payload.
func (c *Conn) Send(p []byte) error {
	if len(p) > MaxFrame {
		return fmt.Errorf("transport: frame of %d bytes exceeds limit", len(p))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(p))), p...))
	return err
}

// Recv reads one frame.
func (c *Conn) Recv() ([]byte, error) {
	var n [4]byte
	if _, err := io.ReadFull(c.r, n[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > MaxFrame {
		return nil, fmt.Errorf("transport: frame of %d bytes exceeds limit", size)
	}
	p := make([]byte, size)
	_, err := io.ReadFull(c.r, p)
	return p, err
}

// Dial connects to addr ("host:port"). With a SOCKS5 address, typically Tor's 127.0.0.1:9050,
// every connection goes through it, which is required for .onion hosts and hides our IP address.
// With socks == "" it dials directly, and only loopback or local-network IP addresses, so that a
// contact code cannot make us reveal our IP address to an arbitrary server.
func Dial(ctx context.Context, addr, socks string) (*Conn, error) {
	var d proxy.ContextDialer = &net.Dialer{}
	if socks == "" {
		host, _, _ := net.SplitHostPort(addr)
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()) {
			return nil, fmt.Errorf("transport: %s is not a local IP address; other hosts are reached only through Tor", addr)
		}
	} else {
		p, err := proxy.SOCKS5("tcp", socks, nil, proxy.Direct)
		if err != nil {
			return nil, err
		}
		d = p.(proxy.ContextDialer)
	}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("transport: dial %s: %w", addr, err)
	}
	return NewConn(c), nil
}
