// Package relay is the zero-trust store-and-forward server, plus the client side of its login.
//
// The relay holds no keys: it sees only the clear-text packet prefix (sender and recipient
// fingerprints) and forwards opaque ciphertext. Delivery is at-least-once in both directions: a
// sender gets a receipt only once its packet is on disk, and a packet stays queued until the
// recipient acknowledges it. Duplicates are discarded by the ratchet.
package relay

import (
	"bytes"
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
	SenderQuota = MailboxSize / 4              // packets one sender may have queued per recipient
	MaxBytes    = 256 << 20                    // total bytes queued across all recipients
	Heartbeat   = 2 * time.Minute              // idle interval between empty keep-alive frames
	Timeout     = 2*Heartbeat + 30*time.Second // silence after which a connection is dead
	forget      = 30 * 24 * time.Hour          // an idle user's empty mailbox is deleted after this
	loginCtx    = "palagos-v1-relay-login"
)

// Item is a queued packet.
type Item struct {
	Packet []byte
	At     time.Time
}

// box is a user's mailbox. Its exported fields are what the relay persists.
type box struct {
	Queue []Item
	Allow []identity.Fingerprint // who may queue packets here: the owner's contacts; nil = anyone
	Seen  time.Time              // the owner's last login

	sent int             // Queue[:sent] was written to the live connection, not yet acknowledged
	conn *transport.Conn // live connection of the owner, if online
	wake chan struct{}
}

// Relay routes packets between logged-in clients.
type Relay struct {
	// Key, if set, is a secret clients must know to log in: it keeps a private relay private.
	Key []byte

	mu      sync.Mutex
	boxes   map[identity.Fingerprint]*box
	size    int
	path    string
	dirty   bool
	routed  uint64        // packets accepted so far
	saved   uint64        // packets accepted and on disk
	savedCh chan struct{} // closed and replaced after each save
	kick    chan struct{}
}

// New returns a relay that persists its mailboxes to path ("" keeps them in memory only).
func New(path string) (*Relay, error) {
	r := &Relay{boxes: map[identity.Fingerprint]*box{}, path: path, savedCh: make(chan struct{}), kick: make(chan struct{}, 1)}
	data, err := os.ReadFile(path)
	if path != "" && err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil && json.Unmarshal(data, &r.boxes) != nil { // e.g. an older format
		log.Printf("relay: %s is unreadable; moved to %[1]s.bad and starting empty", path)
		r.boxes = map[identity.Fingerprint]*box{}
		os.Rename(path, path+".bad")
	}
	for _, b := range r.boxes {
		for _, it := range b.Queue {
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

// Maintain persists the mailboxes shortly after packets arrive, expires old packets every minute,
// and saves once more when ctx ends. A failed save is logged and retried; senders get no receipt
// for packets not yet on disk.
func (r *Relay) Maintain(ctx context.Context) error {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return r.save()
		case <-r.kick:
			time.Sleep(50 * time.Millisecond) // a burst of packets shares one write
		case <-t.C:
			r.expire()
		}
		if err := r.save(); err != nil {
			log.Printf("relay: saving mailboxes: %v", err)
		}
	}
}

func (r *Relay) handle(c *transport.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Minute))
	fp, err := accept(c, r.Key)
	if err != nil || c.Send(nil) != nil { // an empty frame confirms the login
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
	b.conn, b.wake, b.sent, b.Seen = c, wake, 0, time.Now()
	r.mu.Unlock()
	go r.deliver(c, b, wake)

	// Receipts go out in order, each once its packet is on disk (ticket 0 means refused).
	receipts := make(chan uint64, 64)
	defer close(receipts)
	go func() {
		for t := range receipts {
			receipt := transport.Refused
			if t > 0 {
				r.durable(t)
				receipt = transport.Accepted
			}
			c.Send(receipt)
		}
	}()

	for {
		c.SetReadDeadline(time.Now().Add(Timeout))
		p, err := c.Recv()
		if err != nil {
			break
		}
		switch len(p) {
		case 0:
		case 1: // the client processed the oldest packet delivered
			r.mu.Lock()
			if b.conn == c && b.sent > 0 {
				r.drop(b, 1)
			}
			r.mu.Unlock()
		default:
			receipts <- r.route(fp, p)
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
		out := slices.Clone(b.Queue[b.sent:])
		b.sent = len(b.Queue)
		r.mu.Unlock()
		for _, it := range out {
			if c.Send(it.Packet) != nil {
				c.Close()
				return
			}
		}
	}
}

// route handles a packet from a logged-in client and returns its ticket for durable (0 if
// refused). Clients send only in their own name and, once the recipient has registered its
// contacts, only if they are among them: nobody can fill a stranger's mailbox. Until then, so that
// a first message can wait for someone who never logged in, anyone may send within the quotas. A
// full mailbox refuses new packets rather than evicting queued ones.
func (r *Relay) route(from identity.Fingerprint, raw []byte) uint64 {
	p, err := protocol.Parse(raw)
	if err != nil || p.From != from {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.boxes[p.To]
	switch {
	case p.Type == protocol.TypeAllow && p.To == from:
		if len(p.Body)%len(from) != 0 {
			return 0
		}
		b = r.box(from)
		b.Allow = []identity.Fingerprint{}
		for i := 0; i < len(p.Body); i += len(from) {
			b.Allow = append(b.Allow, identity.Fingerprint(p.Body[i:]))
		}
	case b != nil && (b.Allow != nil && !slices.Contains(b.Allow, from) || len(b.Queue) >= MailboxSize ||
		queued(b, from) >= SenderQuota), r.size+len(raw) > MaxBytes:
		return 0
	default:
		b = r.box(p.To)
		b.Queue = append(b.Queue, Item{raw, time.Now()})
		r.size += len(raw)
		if b.wake != nil {
			select {
			case b.wake <- struct{}{}:
			default:
			}
		}
	}
	r.dirty = true
	r.routed++
	select {
	case r.kick <- struct{}{}:
	default:
	}
	return r.routed
}

// queued counts the packets from a sender waiting in b.
func queued(b *box, from identity.Fingerprint) (n int) {
	for _, it := range b.Queue {
		if bytes.Equal(it.Packet[10:42], from[:]) {
			n++
		}
	}
	return n
}

// durable waits until the packet with ticket t is on disk.
func (r *Relay) durable(t uint64) {
	for {
		r.mu.Lock()
		ch, done := r.savedCh, r.path == "" || r.saved >= t
		r.mu.Unlock()
		if done {
			return
		}
		<-ch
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
	for _, it := range b.Queue[:n] {
		r.size -= len(it.Packet)
	}
	b.Queue, b.sent, r.dirty = b.Queue[n:], max(b.sent-n, 0), true
}

func (r *Relay) expire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for fp, b := range r.boxes {
		n := 0
		for n < len(b.Queue) && time.Since(b.Queue[n].At) > MailboxTTL {
			n++
		}
		r.drop(b, n)
		if len(b.Queue) == 0 && b.conn == nil && time.Since(b.Seen) > forget {
			delete(r.boxes, fp)
		}
	}
}

func (r *Relay) save() error {
	r.mu.Lock()
	ticket, data, err := r.routed, []byte(nil), error(nil)
	if r.path != "" && r.dirty {
		data, err = json.Marshal(r.boxes)
		r.dirty = false
	}
	r.mu.Unlock()
	if data != nil {
		err = fsutil.WriteFile(r.path, data)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.dirty = true
		return err
	}
	r.saved = ticket
	close(r.savedCh)
	r.savedCh = make(chan struct{})
	return nil
}

// accept runs the server side of the login: the client proves it owns an identity key by signing
// a fresh challenge, together with the relay's key if it has one.
func accept(c *transport.Conn, key []byte) (identity.Fingerprint, error) {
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
		!ed25519.Verify(pub, loginMessage(challenge, key), resp[ed25519.PublicKeySize:]) {
		return identity.Fingerprint{}, errors.New("relay: bad login")
	}
	return identity.Of(pub), nil
}

func loginMessage(challenge, key []byte) []byte {
	return slices.Concat([]byte(loginCtx), challenge, key)
}

// Login authenticates a client connection as id, with the relay's key if it has one. The relay
// then delivers packets addressed to id; the client must answer each with a receipt.
func Login(c *transport.Conn, id ed25519.PrivateKey, key []byte) error {
	challenge, err := c.Recv()
	if err != nil {
		return err
	}
	if len(challenge) != 32 {
		return errors.New("relay: bad challenge")
	}
	pub := id.Public().(ed25519.PublicKey)
	if err := c.Send(append(pub, ed25519.Sign(id, loginMessage(challenge, key))...)); err != nil {
		return err
	}
	if ok, err := c.Recv(); err != nil || len(ok) != 0 {
		return errors.New("relay: login refused (wrong relay key?)")
	}
	return nil
}
