// Package relay is the zero-trust store-and-forward server, plus the client side of its login.
//
// The relay holds no keys: it sees only the clear-text packet prefix (sender and recipient
// fingerprints) and forwards opaque ciphertext. Delivery is at-least-once: a packet stays queued
// until the recipient acknowledges it, and duplicates are discarded by the ratchet.
package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"palagos/internal/fsutil"
	"palagos/pkg/identity"
	"palagos/pkg/protocol"
	"palagos/pkg/transport"
)

const (
	MailboxTTL  = 72 * time.Hour               // queued packets older than this are dropped
	MailboxSize = 1000                         // packets queued per recipient; more are refused
	MaxBytes    = 256 << 20                    // total bytes queued across all recipients
	Heartbeat   = 2 * time.Minute              // idle interval between empty keep-alive frames
	Timeout     = 2*Heartbeat + 30*time.Second // silence after which a connection is dead
	loginCtx    = "palagos-v1-relay-login"
)

// Frames other than packets: an empty frame is a keep-alive, a one-byte frame acknowledges the
// oldest delivered packet.
var ack = []byte{1}

// Item is a queued packet.
type Item struct {
	Packet []byte
	At     time.Time
}

type box struct {
	queue []Item
	sent  int             // queue[:sent] was written to the live connection, not yet acknowledged
	conn  *transport.Conn // live connection of the recipient, if online
	wake  chan struct{}
}

// Relay routes packets between logged-in clients.
type Relay struct {
	mu    sync.Mutex
	boxes map[identity.Fingerprint]*box
	size  int
	path  string
	dirty bool
}

// New returns a relay that persists its mailboxes to path ("" keeps them in memory only).
func New(path string) (*Relay, error) {
	r := &Relay{boxes: map[identity.Fingerprint]*box{}, path: path}
	saved := map[identity.Fingerprint][]Item{}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &saved); err != nil {
			return nil, err
		}
	} else if path != "" && !os.IsNotExist(err) {
		return nil, err
	}
	for fp, items := range saved {
		r.boxes[fp] = &box{queue: items}
		for _, it := range items {
			r.size += len(it.Packet)
		}
	}
	return r, nil
}

// Serve handles clients accepted on l until it fails.
func (r *Relay) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go r.handle(transport.NewConn(c))
	}
}

// Maintain expires old packets and persists the mailboxes every minute, and once more when ctx
// ends. A failed save is logged and retried: the relay keeps serving from memory meanwhile.
func (r *Relay) Maintain(ctx context.Context) error {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return r.save()
		case <-t.C:
			r.expire()
			if err := r.save(); err != nil {
				log.Printf("relay: saving mailboxes: %v", err)
			}
		}
	}
}

func (r *Relay) handle(c *transport.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Minute))
	fp, err := accept(c)
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})

	wake := make(chan struct{}, 1)
	wake <- struct{}{} // deliver the backlog right away
	r.mu.Lock()
	b := r.box(fp)
	if b.conn != nil { // a newer login replaces a stale connection
		b.conn.Close()
		close(b.wake)
	}
	b.conn, b.wake, b.sent = c, wake, 0
	r.mu.Unlock()
	go r.deliver(c, b, wake)

	for {
		c.SetReadDeadline(time.Now().Add(Timeout))
		p, err := c.Recv()
		if err != nil {
			break
		}
		switch len(p) {
		case 0:
		case len(ack):
			r.mu.Lock()
			if b.conn == c && b.sent > 0 {
				r.drop(b, 1)
			}
			r.mu.Unlock()
		default:
			r.route(fp, p)
		}
	}

	r.mu.Lock()
	if b.conn == c {
		close(b.wake)
		b.conn, b.wake, b.sent = nil, nil, 0
	}
	r.mu.Unlock()
}

// deliver writes queued packets to the recipient's connection as they arrive.
func (r *Relay) deliver(c *transport.Conn, b *box, wake chan struct{}) {
	t := time.NewTicker(Heartbeat)
	defer t.Stop()
	for {
		select {
		case _, ok := <-wake:
			if !ok {
				return
			}
		case <-t.C:
			if c.Send(nil) != nil {
				c.Close()
				return
			}
			continue
		}
		r.mu.Lock()
		out := slices.Clone(b.queue[b.sent:])
		b.sent = len(b.queue)
		r.mu.Unlock()
		for _, it := range out {
			if c.Send(it.Packet) != nil {
				c.Close()
				return
			}
		}
	}
}

// route queues a packet for its recipient. Clients may only send packets in their own name. A
// full mailbox refuses new packets rather than evicting queued ones, so flooding it cannot erase
// messages already waiting.
func (r *Relay) route(from identity.Fingerprint, raw []byte) {
	p, err := protocol.Parse(raw)
	if err != nil || p.From != from {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if b := r.boxes[p.To]; r.size+len(raw) > MaxBytes || b != nil && len(b.queue) >= MailboxSize {
		return
	}
	b := r.box(p.To)
	b.queue = append(b.queue, Item{raw, time.Now()})
	r.size += len(raw)
	r.dirty = true
	if b.wake != nil {
		select {
		case b.wake <- struct{}{}:
		default:
		}
	}
}

func (r *Relay) box(fp identity.Fingerprint) *box {
	if r.boxes[fp] == nil {
		r.boxes[fp] = &box{}
	}
	return r.boxes[fp]
}

// drop removes the n oldest packets of b. Callers hold r.mu.
func (r *Relay) drop(b *box, n int) {
	for _, it := range b.queue[:n] {
		r.size -= len(it.Packet)
	}
	b.queue, b.sent, r.dirty = b.queue[n:], max(b.sent-n, 0), true
}

func (r *Relay) expire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for fp, b := range r.boxes {
		n := 0
		for n < len(b.queue) && time.Since(b.queue[n].At) > MailboxTTL {
			n++
		}
		r.drop(b, n)
		if len(b.queue) == 0 && b.conn == nil {
			delete(r.boxes, fp)
		}
	}
}

func (r *Relay) save() error {
	r.mu.Lock()
	if r.path == "" || !r.dirty {
		r.mu.Unlock()
		return nil
	}
	saved := map[identity.Fingerprint][]Item{}
	for fp, b := range r.boxes {
		if len(b.queue) > 0 {
			saved[fp] = b.queue
		}
	}
	data, err := json.Marshal(saved)
	r.dirty = false
	r.mu.Unlock()
	if err == nil {
		err = fsutil.WriteFile(r.path, data)
	}
	if err != nil {
		r.mu.Lock()
		r.dirty = true
		r.mu.Unlock()
	}
	return err
}

// accept runs the server side of the login: the client proves it owns an identity key by signing
// a fresh challenge, so nobody can drain another user's mailbox.
func accept(c *transport.Conn) (identity.Fingerprint, error) {
	challenge := make([]byte, 32)
	rand.Read(challenge)
	if err := c.Send(challenge); err != nil {
		return identity.Fingerprint{}, err
	}
	resp, err := c.Recv()
	if err != nil {
		return identity.Fingerprint{}, err
	}
	pub := ed25519.PublicKey(resp[:min(len(resp), ed25519.PublicKeySize)])
	if len(resp) != ed25519.PublicKeySize+ed25519.SignatureSize ||
		!ed25519.Verify(pub, append([]byte(loginCtx), challenge...), resp[ed25519.PublicKeySize:]) {
		return identity.Fingerprint{}, errors.New("relay: bad login")
	}
	return identity.Of(pub), nil
}

// Login authenticates a client connection as id. The relay then delivers packets addressed to
// id; the client must answer each with Ack.
func Login(c *transport.Conn, id ed25519.PrivateKey) error {
	challenge, err := c.Recv()
	if err != nil {
		return err
	}
	if len(challenge) != 32 {
		return errors.New("relay: bad challenge")
	}
	pub := id.Public().(ed25519.PublicKey)
	return c.Send(append(pub, ed25519.Sign(id, append([]byte(loginCtx), challenge...))...))
}

// Ack acknowledges the oldest packet the relay delivered on c.
func Ack(c *transport.Conn) error { return c.Send(ack) }
