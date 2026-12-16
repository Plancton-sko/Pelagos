// Package relay is the zero-trust store-and-forward server, plus the client side of its login.
//
// The relay holds no keys: it sees only the clear-text packet prefix (sender and recipient
// fingerprints) and forwards opaque ciphertext. Delivery is at-least-once in both directions: a
// sender gets a receipt only once its packet is on disk, and a packet stays queued until the
// recipient acknowledges it. Duplicates are discarded by the ratchet.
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
	MailboxTTL  = 72 * time.Hour  // queued packets older than this are dropped
	MailboxSize = 1000            // packets from contacts queued per recipient; more are refused
	SenderQuota = MailboxSize / 4 // packets one contact may have queued per recipient
	MaxBytes    = 256 << 20       // everything the relay keeps: packets, allow lists, mailboxes

	// Strangers, senders the recipient has not listed (anyone, before its first allow list), may
	// only queue handshake Inits, which wait until the recipient lists them. They have a share of
	// their own, so they can never crowd out contacts.
	StrangerQuota = 2        // Inits from one stranger per mailbox
	MaxHeld       = 32       // strangers' Inits per mailbox
	MaxHeldBytes  = 16 << 20 // strangers' Inits in all, within MaxBytes

	Burst = 300 // packets a connection may send at once; then Rate per second
	Rate  = 20

	Heartbeat = 2 * time.Minute              // idle interval between empty keep-alive frames
	Timeout   = 2*Heartbeat + 30*time.Second // silence after which a connection is dead
	forget    = 30 * 24 * time.Hour          // an idle user's empty mailbox is deleted after this
	boxCost   = 64                           // bytes counted for a mailbox, besides its allow list
	loginCtx  = "palagos-v1-relay-login"
)

// Item is a queued packet.
type Item struct {
	Packet   []byte
	At       time.Time
	Stranger bool `json:",omitempty"` // counts against the strangers' share
}

func (it Item) from() identity.Fingerprint { return identity.Fingerprint(it.Packet[10:42]) }

// box is a user's mailbox. Its exported fields are what the relay persists.
type box struct {
	Queue []Item
	Allow []identity.Fingerprint // who may queue packets here: the owner's contacts; nil = nobody yet
	Seen  time.Time              // the owner's last login

	sent       int             // Queue[:sent] was written to the live connection, not yet acknowledged
	registered bool            // the live connection has sent its allow list: delivery may start
	conn       *transport.Conn // live connection of the owner, if online
	wake       chan struct{}
}

func (b *box) allows(from identity.Fingerprint) bool { return slices.Contains(b.Allow, from) }

func (b *box) count(f func(Item) bool) (n int) {
	for _, it := range b.Queue {
		if f(it) {
			n++
		}
	}
	return n
}

func (b *box) poke() {
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

// Relay routes packets between logged-in clients.
type Relay struct {
	// Key, if set, is a secret clients must know to log in: it keeps a private relay private.
	Key []byte

	mu      sync.Mutex
	boxes   map[identity.Fingerprint]*box
	size    int // bytes kept for contacts: their packets, allow lists and mailboxes
	held    int // bytes kept for strangers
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
			r.account(it, 1)
		}
		if b.Allow != nil {
			r.size += boxCost + len(b.Allow)*len(identity.Fingerprint{})
		}
	}
	return r, nil
}

// account adds (sign 1) or removes (sign -1) a queued packet's bytes. Callers hold r.mu.
func (r *Relay) account(it Item, sign int) {
	if it.Stranger {
		r.held += sign * len(it.Packet)
	} else {
		r.size += sign * len(it.Packet)
	}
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
	pub, err := accept(c, r.Key)
	if err != nil || c.Send(nil) != nil { // an empty frame confirms the login
		return
	}
	c.SetDeadline(time.Time{})
	fp := identity.Of(pub)

	wake := make(chan struct{}, 1)
	r.mu.Lock()
	b := r.box(fp)
	if b.conn != nil { // a newer login replaces a stale connection
		b.conn.Close()
		close(b.wake)
	}
	b.conn, b.wake, b.sent, b.registered, b.Seen = c, wake, 0, false, time.Now()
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

	tokens, last := float64(Burst), time.Now()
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
				r.account(b.Queue[0], -1)
				b.Queue, b.sent, r.dirty = b.Queue[1:], b.sent-1, true
			}
			r.mu.Unlock()
		default:
			now := time.Now()
			tokens, last = min(Burst, tokens+now.Sub(last).Seconds()*Rate), now
			t := uint64(0)
			if tokens >= 1 {
				tokens--
				t = r.route(c, pub, p)
			}
			receipts <- t
		}
	}

	r.mu.Lock()
	if b.conn == c {
		close(b.wake)
		b.conn, b.wake, b.sent, b.registered = nil, nil, 0, false
		if b.Allow == nil && len(b.Queue) == 0 { // a login alone leaves nothing behind
			delete(r.boxes, fp)
		}
	}
	r.mu.Unlock()
}

// deliver writes queued packets to the recipient's connection as they arrive, once the
// connection has sent its allow list, and only those from senders on it: the others wait.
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
		var out [][]byte
		if b.registered {
			// Queue[:sent] keeps its order, which is that of the receipts to come; the packets
			// to deliver now are moved right after it, those that must wait to the end.
			var ready, waiting []Item
			for _, it := range b.Queue[b.sent:] {
				if b.allows(it.from()) {
					ready = append(ready, it)
					out = append(out, it.Packet)
				} else {
					waiting = append(waiting, it)
				}
			}
			copy(b.Queue[b.sent:], append(ready, waiting...))
			b.sent += len(ready)
		}
		r.mu.Unlock()
		for _, p := range out {
			if c.Send(p) != nil {
				c.Close()
				return
			}
		}
	}
}

// route handles a packet from the client logged in as pub on c, and returns its ticket for
// durable (0 if refused). Clients send only in their own name. A recipient's contacts may queue
// any packet within their quotas; anyone else only a signed Init, which waits until the recipient
// lists its sender, or expires. A full mailbox refuses new packets rather than evicting queued ones.
func (r *Relay) route(c *transport.Conn, pub ed25519.PublicKey, raw []byte) uint64 {
	from := identity.Of(pub)
	p, err := protocol.Parse(raw)
	if err != nil || p.From != from {
		return 0
	}
	signedInit := p.Type == protocol.TypeInit && protocol.CheckInit(pub, p) == nil
	r.mu.Lock()
	defer r.mu.Unlock()
	b, it := r.boxes[p.To], Item{Packet: raw, At: time.Now()}
	switch {
	case p.Type == protocol.TypeAllow:
		return r.register(c, from, p)
	case p.Type < protocol.TypeInit || p.Type > protocol.TypeData || len(raw) > protocol.MaxPacket:
		return 0
	case b != nil && b.allows(from):
		if b.count(func(it Item) bool { return !it.Stranger }) >= MailboxSize ||
			b.count(func(it Item) bool { return !it.Stranger && it.from() == from }) >= SenderQuota ||
			r.size+len(raw) > MaxBytes-MaxHeldBytes {
			return 0
		}
	default:
		it.Stranger = true
		if !signedInit || r.held+len(raw) > MaxHeldBytes || b != nil &&
			(b.count(func(it Item) bool { return it.Stranger }) >= MaxHeld ||
				b.count(func(it Item) bool { return it.Stranger && it.from() == from }) >= StrangerQuota) {
			return 0
		}
	}
	b = r.box(p.To)
	b.Queue = append(b.Queue, it)
	r.account(it, 1)
	b.poke()
	return r.changed()
}

// register replaces the allow list of from with the fingerprints (32 bytes each) in p's body,
// and starts delivery on c. Callers hold r.mu.
func (r *Relay) register(c *transport.Conn, from identity.Fingerprint, p *protocol.Packet) uint64 {
	if p.To != from || len(p.Body)%len(from) != 0 {
		return 0
	}
	b := r.box(from)
	cost := len(p.Body) - len(b.Allow)*len(from)
	if b.Allow == nil {
		cost += boxCost
	}
	if r.size+cost > MaxBytes-MaxHeldBytes {
		return 0
	}
	r.size += cost
	b.Allow = []identity.Fingerprint{}
	for i := 0; i < len(p.Body); i += len(from) {
		b.Allow = append(b.Allow, identity.Fingerprint(p.Body[i:]))
	}
	if b.conn == c {
		b.registered = true
		b.poke() // waiting packets may now be delivered
	}
	return r.changed()
}

// changed marks the mailboxes for saving and returns the ticket durable waits for. Callers hold
// r.mu.
func (r *Relay) changed() uint64 {
	r.dirty = true
	r.routed++
	select {
	case r.kick <- struct{}{}:
	default:
	}
	return r.routed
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

// expire drops packets older than MailboxTTL, except those already written to a connection, whose
// receipts are still due, and forgets the empty mailboxes of users idle for a long time.
func (r *Relay) expire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for fp, b := range r.boxes {
		kept := slices.DeleteFunc(b.Queue[b.sent:], func(it Item) bool {
			old := time.Since(it.At) > MailboxTTL
			if old {
				r.account(it, -1)
				r.dirty = true
			}
			return old
		})
		b.Queue = b.Queue[:b.sent+len(kept)]
		if len(b.Queue) == 0 && b.conn == nil && time.Since(b.Seen) > forget {
			if b.Allow != nil {
				r.size -= boxCost + len(b.Allow)*len(fp)
			}
			delete(r.boxes, fp)
			r.dirty = true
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
func accept(c *transport.Conn, key []byte) (ed25519.PublicKey, error) {
	challenge := make([]byte, 32)
	rand.Read(challenge)
	if err := c.Send(challenge); err != nil {
		return nil, err
	}
	resp, err := c.Recv()
	if err != nil {
		return nil, err
	}
	pub := ed25519.PublicKey(resp[:min(len(resp), ed25519.PublicKeySize)])
	if len(resp) != ed25519.PublicKeySize+ed25519.SignatureSize ||
		!ed25519.Verify(pub, loginMessage(challenge, key), resp[ed25519.PublicKeySize:]) {
		return nil, errors.New("relay: bad login")
	}
	return pub, nil
}

func loginMessage(challenge, key []byte) []byte {
	return slices.Concat([]byte(loginCtx), challenge, key)
}

// Login authenticates a client connection as id, with the relay's key if it has one. The client
// must then send its allow list, after which the relay delivers the packets addressed to id; the
// client must answer each with a receipt.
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
