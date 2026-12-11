// Package client is the Palagos engine: identity, contacts, sessions and message history, kept in
// one state file, plus the networking that moves packets through a relay or directly between peers.
// The CLI, the HTTP API and the C bridge are thin layers over Node.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"palagos/internal/fsutil"
	"palagos/pkg/identity"
	"palagos/pkg/protocol"
	"palagos/pkg/relay"
	"palagos/pkg/transport"
)

// Config configures a node. Setting Relay selects relay mode; otherwise the node runs in direct
// mode: it listens for peers itself and dials the address in each contact's code.
type Config struct {
	State           string // path of the state file, one per profile
	Passphrase      string // encrypts the state file at rest when set
	Relay           string // relay address, e.g. "xxx.onion:9090"
	Socks           string // Tor SOCKS5 proxy; empty dials directly (tests and trusted LANs only)
	Listen          string // direct mode: local address for incoming peers (default 127.0.0.1:0)
	Control         string // direct mode: Tor control port used to publish an onion service
	ControlPassword string
	Logf            func(format string, args ...any) `json:"-"`
}

const (
	// A handshake left unanswered this long is restarted, e.g. after the relay expired our Init.
	handshakeRetry = 6 * time.Hour
	// MaxMessage bounds a message's size, well under a transport frame once encrypted.
	MaxMessage = 32 << 10
	// maxBatch bounds the messages encrypted per send attempt: if the connection then fails, the
	// receiver has at most this many message keys to skip.
	maxBatch = 100
)

// Node is a running Palagos client.
type Node struct {
	// OnMessage, if set, is called for each message received. Set it before Run.
	OnMessage func(from identity.Fingerprint, name string, m Message)

	cfg   Config
	id    ed25519.PrivateKey
	me    identity.Fingerprint
	vault *vault
	lock  io.Closer
	wake  chan struct{}

	mu    sync.Mutex
	st    state
	relay *transport.Conn
	peers map[identity.Fingerprint]*transport.Conn // direct mode: connections we dialed
}

// Open loads the state file, creating a new identity if it does not exist. The profile stays locked
// against other processes until Close: two processes on one state file would reuse message keys.
func Open(cfg Config) (*Node, error) {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	n := &Node{cfg: cfg, wake: make(chan struct{}, 1), peers: map[identity.Fingerprint]*transport.Conn{}}
	var err error
	if n.lock, err = fsutil.Lock(cfg.State); err != nil {
		return nil, fmt.Errorf("profile %s: %w", cfg.State, err)
	}
	if n.vault, err = openVault(cfg.State, cfg.Passphrase, &n.st); err != nil {
		n.lock.Close()
		return nil, err
	}
	if n.st.Seed == nil {
		n.st.Seed = make([]byte, ed25519.SeedSize)
		rand.Read(n.st.Seed)
	}
	if n.st.Contacts == nil {
		n.st.Contacts = map[identity.Fingerprint]*contact{}
	}
	n.id = ed25519.NewKeyFromSeed(n.st.Seed)
	n.me = identity.Of(n.public())
	if err := n.vault.save(&n.st); err != nil {
		n.lock.Close()
		return nil, err
	}
	return n, nil
}

// Close releases the profile. Call it after Run has returned.
func (n *Node) Close() error { return n.lock.Close() }

func (n *Node) public() ed25519.PublicKey { return n.id.Public().(ed25519.PublicKey) }

// Fingerprint identifies this node.
func (n *Node) Fingerprint() identity.Fingerprint { return n.me }

// Code is the contact code to give to people who want to talk to us.
func (n *Node) Code() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return identity.Code(n.public(), n.st.Address)
}

// ContactInfo describes a contact.
type ContactInfo struct {
	Fingerprint  identity.Fingerprint `json:"fingerprint"`
	Name         string               `json:"name"`
	Address      string               `json:"address,omitempty"`
	SafetyNumber string               `json:"safety_number"`
	Secure       bool                 `json:"secure"` // a session is established
	Last         *Message             `json:"last,omitempty"`
}

// AddContact saves a contact from its code, or renames it and updates its address.
func (n *Node) AddContact(name, code string) (ContactInfo, error) {
	key, address, err := identity.ParseCode(code)
	if err != nil {
		return ContactInfo{}, err
	}
	fp := identity.Of(key)
	if name = strings.TrimSpace(name); name == "" {
		return ContactInfo{}, errors.New("contact name is empty")
	}
	if fp == n.me {
		return ContactInfo{}, errors.New("that is your own contact code")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for other, c := range n.st.Contacts {
		if other != fp && strings.EqualFold(c.Name, name) {
			return ContactInfo{}, fmt.Errorf("another contact is already named %q", name)
		}
	}
	c := n.st.Contacts[fp]
	if c == nil {
		c = &contact{Key: key}
		n.st.Contacts[fp] = c
	}
	c.Name, c.Address = name, address
	return n.info(fp, c), n.save()
}

// Contacts lists contacts by name.
func (n *Node) Contacts() []ContactInfo {
	n.mu.Lock()
	defer n.mu.Unlock()
	list := []ContactInfo{}
	for fp, c := range n.st.Contacts {
		list = append(list, n.info(fp, c))
	}
	slices.SortFunc(list, func(a, b ContactInfo) int { return strings.Compare(a.Name, b.Name) })
	return list
}

func (n *Node) info(fp identity.Fingerprint, c *contact) ContactInfo {
	i := ContactInfo{fp, c.Name, c.Address, identity.SafetyNumber(n.public(), c.Key), len(c.Sessions) > 0, nil}
	if len(c.Messages) > 0 {
		last := c.Messages[len(c.Messages)-1]
		i.Last = &last
	}
	return i
}

// Find returns the contact whose name or fingerprint is s.
func (n *Node) Find(s string) (identity.Fingerprint, error) {
	for _, c := range n.Contacts() {
		if strings.EqualFold(c.Name, s) || c.Fingerprint.String() == s {
			return c.Fingerprint, nil
		}
	}
	return identity.Fingerprint{}, fmt.Errorf("no contact %q", s)
}

// Messages returns the conversation with a contact.
func (n *Node) Messages(fp identity.Fingerprint) ([]Message, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.st.Contacts[fp]
	if c == nil {
		return nil, fmt.Errorf("no contact %s", fp)
	}
	return slices.Clone(c.Messages), nil
}

// Send queues a message. It is delivered once a session exists and the network allows; until then
// it stays in the history with Sent == false.
func (n *Node) Send(fp identity.Fingerprint, text string) error {
	if text = strings.TrimSpace(text); text == "" {
		return errors.New("message is empty")
	}
	if len(text) > MaxMessage {
		return fmt.Errorf("message is longer than %d bytes", MaxMessage)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.st.Contacts[fp]
	if c == nil {
		return fmt.Errorf("no contact %s", fp)
	}
	c.Messages = append(c.Messages, Message{Out: true, Text: text, At: time.Now()})
	n.kick()
	return n.save()
}

// Run connects the node to the network until ctx ends.
func (n *Node) Run(ctx context.Context) error {
	if n.cfg.Relay != "" {
		go n.relayLoop(ctx)
	} else if err := n.listen(ctx); err != nil {
		return err
	}
	defer n.disconnect()
	retry := time.NewTicker(30 * time.Second)
	defer retry.Stop()
	for {
		n.flush(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-n.wake:
		case <-retry.C:
		}
	}
}

func (n *Node) kick() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

func (n *Node) save() error {
	err := n.vault.save(&n.st)
	if err != nil {
		n.cfg.Logf("saving state: %v", err)
	}
	return err
}

// flush sends every contact's queued handshake packets and unsent messages. It runs on one
// goroutine only, so a message is never encrypted twice. Nothing is encrypted, and no handshake
// started, before a connection exists: each attempt that fails afterwards leaves the receiver a
// gap in the ratchet to skip, and too large a gap breaks the session.
func (n *Node) flush(ctx context.Context) {
	n.mu.Lock()
	fps := slices.Collect(maps.Keys(n.st.Contacts))
	n.mu.Unlock()
	for _, fp := range fps {
		n.mu.Lock()
		c := n.st.Contacts[fp]
		name, address, waiting := c.Name, c.Address, len(c.Queue) > 0 || len(c.unsent()) > 0
		n.mu.Unlock()
		if !waiting {
			continue
		}
		conn, err := n.connect(ctx, fp, address)
		if err != nil {
			if err != errOffline {
				n.cfg.Logf("connecting to %s: %v", name, err)
			}
			continue
		}
		n.mu.Lock()
		queued, msgs, pkts := n.outgoing(fp, c)
		n.mu.Unlock()
		sent := 0
		for ; sent < len(pkts); sent++ {
			if err := conn.Send(pkts[sent]); err != nil {
				n.cfg.Logf("sending to %s: %v", name, err)
				conn.Close()
				break
			}
		}
		n.mu.Lock()
		for _, p := range queued[:min(sent, len(queued))] {
			if len(c.Queue) > 0 && bytes.Equal(c.Queue[0], p) {
				c.Queue = c.Queue[1:]
			}
		}
		for _, i := range msgs[:max(sent-len(queued), 0)] {
			c.Messages[i].Sent = true
		}
		if sent == len(pkts) && len(msgs) == maxBatch {
			n.kick() // more to send
		}
		n.save()
		n.mu.Unlock()
	}
}

// unsent returns the indices of messages still to send.
func (c *contact) unsent() (msgs []int) {
	for i, m := range c.Messages {
		if m.Out && !m.Sent {
			msgs = append(msgs, i)
		}
	}
	return msgs
}

// outgoing returns what c is waiting to receive: queued handshake packets, then unsent messages
// encrypted for the session (msgs holds their indices). Without a session it starts a handshake.
func (n *Node) outgoing(fp identity.Fingerprint, c *contact) (queued [][]byte, msgs []int, pkts [][]byte) {
	msgs = c.unsent()
	msgs = msgs[:min(len(msgs), maxBatch)]
	session := c.newest()
	if session == nil && len(msgs) > 0 && (c.Pending == nil || time.Since(time.Unix(0, int64(c.Pending.Epoch))) > handshakeRetry) {
		epoch := uint64(time.Now().UnixNano())
		if c.Pending != nil {
			epoch = max(epoch, c.Pending.Epoch+2)
		}
		c.Pending = protocol.Initiate(n.id, c.Key, epoch)
		c.Queue = append(c.Queue, c.Pending.Init)
		n.save()
	}
	queued = slices.Clone(c.Queue)
	if session == nil {
		return queued, nil, queued
	}
	pkts = queued
	for _, i := range msgs {
		pkts = append(pkts, session.Seal(n.me, fp, []byte(c.Messages[i].Text)))
	}
	// Save the advanced ratchet before anything leaves: after a crash, a stale state would
	// encrypt new messages with message keys already used.
	if len(msgs) > 0 && n.save() != nil {
		return queued, nil, queued
	}
	return queued, msgs, pkts
}

var errOffline = errors.New("relay is offline")

// connect returns the connection to reach a contact: the relay's, or in direct mode one to the
// contact, dialed if needed.
func (n *Node) connect(ctx context.Context, fp identity.Fingerprint, address string) (*transport.Conn, error) {
	n.mu.Lock()
	c := n.relay
	if n.cfg.Relay == "" {
		c = n.peers[fp]
	}
	n.mu.Unlock()
	switch {
	case c != nil:
		return c, nil
	case n.cfg.Relay != "":
		return nil, errOffline
	case address == "":
		return nil, errors.New("contact has no address for direct connections")
	}
	dctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	c, err := transport.Dial(dctx, address, n.cfg.Socks)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.peers[fp] = c
	n.mu.Unlock()
	go func() {
		n.serve(c, false)
		n.mu.Lock()
		if n.peers[fp] == c {
			delete(n.peers, fp)
		}
		n.mu.Unlock()
	}()
	return c, nil
}

// serve reads packets from a connection until it fails.
func (n *Node) serve(c *transport.Conn, viaRelay bool) error {
	defer c.Close()
	for {
		c.SetReadDeadline(time.Now().Add(relay.Timeout))
		p, err := c.Recv()
		if err != nil {
			return err
		}
		if len(p) <= 1 { // keep-alive
			continue
		}
		if err := n.receive(p); err != nil {
			return err // not acknowledged: the relay delivers it again
		}
		if viaRelay {
			if err := relay.Ack(c); err != nil {
				return err
			}
		}
	}
}

// receive handles one incoming packet. Invalid packets, and those from people who are not
// contacts, are dropped; the only error returned is failing to save one that was accepted.
func (n *Node) receive(raw []byte) error {
	p, err := protocol.Parse(raw)
	if err != nil || p.To != n.me {
		return nil
	}
	n.mu.Lock()
	c := n.st.Contacts[p.From]
	if c == nil {
		n.mu.Unlock()
		n.cfg.Logf("dropped a packet from unknown sender %s", p.From)
		return nil
	}
	var got *Message
	switch s := c.session(p.Epoch); p.Type {
	case protocol.TypeInit:
		switch {
		case s != nil: // retransmitted: our Resp may have been lost
			if s.Resp != nil && !slices.ContainsFunc(c.Queue, func(q []byte) bool { return bytes.Equal(q, s.Resp) }) {
				c.Queue = append(c.Queue, s.Resp)
			}
		case len(c.Sessions) == maxSessions && p.Epoch < c.Sessions[0].Epoch:
			err = errors.New("stale handshake")
		default:
			if s, err = protocol.Accept(n.id, c.Key, p); err == nil {
				c.add(s)
				c.Queue = append(c.Queue, s.Resp)
			}
		}
	case protocol.TypeResp:
		if s == nil && c.Pending != nil {
			if s, err = c.Pending.Complete(c.Key, p); err == nil {
				c.add(s)
				c.Pending = nil
			}
		}
	case protocol.TypeData:
		if s == nil {
			err = errors.New("unknown session")
			break
		}
		var text []byte
		if text, err = s.Open(p); err == nil {
			s.Resp = nil // the peer evidently has the session
			got = &Message{Text: string(text), At: time.Now()}
			c.Messages = append(c.Messages, *got)
		}
	}
	var saveErr error
	if err == nil {
		saveErr = n.save()
		n.kick()
	}
	name, cb := c.Name, n.OnMessage
	n.mu.Unlock()
	if err != nil {
		n.cfg.Logf("dropped a packet from %s: %v", name, err)
	} else if got != nil && cb != nil {
		cb(p.From, name, *got)
	}
	return saveErr
}

// relayLoop keeps a logged-in connection to the relay, reconnecting with backoff.
func (n *Node) relayLoop(ctx context.Context) {
	for wait := time.Second; ; wait = min(2*wait, time.Minute) {
		start := time.Now()
		err := n.relaySession(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			wait = time.Second
		}
		n.cfg.Logf("relay: %v; reconnecting in %s", err, wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (n *Node) relaySession(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	c, err := transport.Dial(dctx, n.cfg.Relay, n.cfg.Socks)
	if err != nil {
		return err
	}
	defer context.AfterFunc(ctx, func() { c.Close() })()
	c.SetDeadline(time.Now().Add(time.Minute))
	if err := relay.Login(c, n.id); err != nil {
		c.Close()
		return err
	}
	c.SetDeadline(time.Time{})
	n.cfg.Logf("relay: connected to %s", n.cfg.Relay)
	n.mu.Lock()
	n.relay = c
	n.mu.Unlock()
	n.kick()
	go func() {
		for t := time.NewTicker(relay.Heartbeat); c.Send(nil) == nil; <-t.C {
		}
	}()
	err = n.serve(c, true)
	n.mu.Lock()
	n.relay = nil
	n.mu.Unlock()
	return err
}

// listen accepts direct connections and, given a Tor control port, publishes them as an onion
// service whose address goes into our contact code.
func (n *Node) listen(ctx context.Context) error {
	addr := n.cfg.Listen
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	public := l.Addr().String()
	if n.cfg.Control != "" {
		n.mu.Lock()
		key := n.st.OnionKey
		n.mu.Unlock()
		onion, key, service, err := transport.AddOnion(n.cfg.Control, n.cfg.ControlPassword, 9090, public, key)
		if err != nil {
			l.Close()
			return err
		}
		context.AfterFunc(ctx, func() { service.Close() })
		public = onion
		n.mu.Lock()
		n.st.OnionKey = key
		n.mu.Unlock()
	} else {
		n.cfg.Logf("direct mode without Tor: reachable at %s only", public)
	}
	context.AfterFunc(ctx, func() { l.Close() })
	n.mu.Lock()
	n.st.Address = public
	n.save()
	n.mu.Unlock()
	n.cfg.Logf("listening for peers at %s", public)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go n.serve(transport.NewConn(c), false)
		}
	}()
	return nil
}

func (n *Node) disconnect() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.peers {
		c.Close()
	}
	if n.relay != nil {
		n.relay.Close()
	}
}
