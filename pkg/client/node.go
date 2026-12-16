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
	RelayKey        string // the relay's access key, if it has one
	Socks           string // Tor SOCKS5 proxy; empty dials local IP addresses directly, without Tor
	Listen          string // direct mode: local address for incoming peers (default 127.0.0.1:0)
	Control         string // direct mode: Tor control port used to publish an onion service
	ControlPassword string
	Logf            func(format string, args ...any) `json:"-"`
}

const (
	// A handshake left unanswered this long is restarted: the relay has expired our Init.
	handshakeRetry = relay.MailboxTTL
	// MaxMessage bounds a message's size, well under a transport frame once encrypted.
	MaxMessage = protocol.MaxMessage
	// maxBatch bounds the messages sent per attempt.
	maxBatch = 100
	// maxContacts keeps our contact list within one frame when registering it with the relay.
	maxContacts = 2000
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

	mu         sync.Mutex
	st         state
	relay      *link
	registered *link                          // the relay connection on which our contact list was accepted
	allowed    int                            // how many contacts it had
	peers      map[identity.Fingerprint]*link // direct mode: connections we dialed
	listening  bool                           // direct mode: reachable by peers
	netErr     string                         // the latest network problem
	reset      chan struct{}                  // SetRelay changed the configuration
}

// Open loads the state file, creating a new identity if it does not exist. The profile stays locked
// against other processes until Close: two processes on one state file would reuse message keys.
func Open(cfg Config) (*Node, error) {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	n := &Node{cfg: cfg, wake: make(chan struct{}, 1), reset: make(chan struct{}, 1), peers: map[identity.Fingerprint]*link{}}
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
	if n.cfg.Relay == "" { // no relay given: the one chosen in the app, if any
		n.cfg.Relay, n.cfg.RelayKey = n.st.Relay, n.st.RelayKey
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
	Secure       bool                 `json:"secure"`   // a session is established
	Received     int                  `json:"received"` // messages received, for unread counts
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
		if len(n.st.Contacts) >= maxContacts {
			return ContactInfo{}, fmt.Errorf("at most %d contacts", maxContacts)
		}
		c = &contact{Key: key}
		n.st.Contacts[fp] = c
		n.kick() // the relay must learn the new contact may write to us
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
	i := ContactInfo{fp, c.Name, c.Address, identity.SafetyNumber(n.public(), c.Key), len(c.Sessions) > 0, 0, nil}
	for _, m := range c.Messages {
		if !m.Out {
			i.Received++
		}
	}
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
	return append([]Message{}, c.Messages...), nil // [] rather than null in JSON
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

// Status tells how the node is connected.
type Status struct {
	Mode   string `json:"mode"` // "relay" or "direct"
	Relay  string `json:"relay,omitempty"`
	Online bool   `json:"online"`          // logged in to the relay, or reachable by peers
	Error  string `json:"error,omitempty"` // the latest network problem
}

// Status reports how the node is connected.
func (n *Node) Status() Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cfg.Relay != "" {
		return Status{"relay", n.cfg.Relay, n.relay != nil, n.netErr}
	}
	return Status{"direct", "", n.listening, n.netErr}
}

// Run connects the node to the network until ctx ends. Network failures do not stop it: they are
// retried, and reported by Status.
func (n *Node) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		n.mu.Lock()
		relayAddr, key := n.cfg.Relay, n.cfg.RelayKey
		n.mu.Unlock()
		netCtx, stop := context.WithCancel(ctx)
		n.run(netCtx, relayAddr, key)
		stop()
		n.disconnect()
	}
	return nil
}

// run connects with one configuration until ctx ends or SetRelay changes it.
func (n *Node) run(ctx context.Context, relayAddr, key string) {
	if relayAddr != "" {
		go n.relayLoop(ctx, relayAddr, key)
	}
	retry := time.NewTicker(30 * time.Second)
	defer retry.Stop()
	for {
		n.mu.Lock()
		listening := n.listening
		n.mu.Unlock()
		if relayAddr == "" && !listening {
			n.problem(n.listen(ctx))
		}
		n.flush(ctx)
		select {
		case <-ctx.Done():
			return
		case <-n.reset:
			return
		case <-n.wake:
		case <-retry.C:
		}
	}
}

// problem records the latest network error for Status; nil clears it.
func (n *Node) problem(err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.netErr = ""; err != nil {
		n.netErr = err.Error()
		n.cfg.Logf("%v", err)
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

// flush sends every contact's queued handshake packets and unsent messages, and registers our
// contacts with the relay. It runs on one goroutine only. Each message is encrypted once: the
// packet is saved and sent again, identical, until the relay or the peer accepts it, so neither a
// crash, a lost connection nor a refusal makes the ratchet reuse or skip a key.
func (n *Node) flush(ctx context.Context) {
	n.register(ctx)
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
		l, err := n.connect(ctx, fp, address)
		if err != nil {
			if err != errOffline {
				n.cfg.Logf("connecting to %s: %v", name, err)
			}
			continue
		}
		n.mu.Lock()
		pkts, msgs := n.outgoing(fp, c)
		n.mu.Unlock()
		accepted := n.transmit(ctx, l, pkts)
		n.mu.Lock()
		for i, ok := range accepted {
			switch {
			case !ok:
			case msgs[i] < 0:
				c.Queue = slices.DeleteFunc(c.Queue, func(q []byte) bool { return bytes.Equal(q, pkts[i]) })
			default:
				c.Messages[msgs[i]].Sent = true
				delete(c.Sealed, msgs[i])
			}
		}
		if !slices.Contains(accepted, false) && c.newest() != nil && len(c.unsent()) > 0 {
			n.kick() // more than one batch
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

// outgoing returns the packets c is waiting for: queued handshake packets, then unsent messages
// encrypted for a session (msgs[i] is the message index of pkts[i], or -1 for a handshake
// packet). Without a session it starts a handshake.
func (n *Node) outgoing(fp identity.Fingerprint, c *contact) (pkts [][]byte, msgs []int) {
	unsent := c.unsent()
	unsent = unsent[:min(len(unsent), maxBatch)]
	session := c.newest()
	if session == nil && len(unsent) > 0 && (c.Pending == nil || time.Since(time.Unix(0, int64(c.Pending.Epoch))) > handshakeRetry) {
		epoch := uint64(time.Now().UnixNano())
		if c.Pending != nil {
			epoch = max(epoch, c.Pending.Epoch+2)
		}
		c.Pending = protocol.Initiate(n.id, c.Key, epoch)
		c.Queue = append(c.Queue, c.Pending.Init)
		n.save()
	}
	for _, p := range c.Queue {
		pkts, msgs = append(pkts, p), append(msgs, -1)
	}
	if session == nil {
		return pkts, msgs
	}
	sealed := false
	for _, i := range unsent {
		p, _ := protocol.Parse(c.Sealed[i])
		if p == nil || c.session(p.Epoch) == nil { // not sealed yet, or for a session now gone
			if c.Sealed == nil {
				c.Sealed = map[int][]byte{}
			}
			c.Sealed[i], sealed = session.Seal(n.me, fp, []byte(c.Messages[i].Text)), true
		}
		pkts, msgs = append(pkts, c.Sealed[i]), append(msgs, i)
	}
	// The sealed packets must be on disk before any leaves: after a crash, a stale state would
	// encrypt other messages with keys already used.
	if sealed && n.save() != nil {
		return pkts[:len(c.Queue)], msgs[:len(c.Queue)]
	}
	return pkts, msgs
}

// register gives the relay our contact list: only contacts may queue packets for us, and the
// relay delivers nothing before it has the list. It runs again after each login and each new
// contact.
func (n *Node) register(ctx context.Context) {
	n.mu.Lock()
	l, count := n.relay, len(n.st.Contacts)
	if l == nil || n.registered == l && n.allowed == count {
		n.mu.Unlock()
		return
	}
	var fps []byte
	for fp := range n.st.Contacts {
		fps = append(fps, fp[:]...)
	}
	n.mu.Unlock()
	if !n.transmit(ctx, l, [][]byte{(&protocol.Packet{Type: protocol.TypeAllow, From: n.me, To: n.me, Body: fps}).Marshal()})[0] {
		n.cfg.Logf("relay: our contact list was not accepted; retrying")
		return
	}
	n.mu.Lock()
	n.registered, n.allowed = l, count
	n.mu.Unlock()
}

// link is a connection we send packets on; its reader hands the receipts over to transmit.
type link struct {
	*transport.Conn
	receipts chan byte
}

func newLink(c *transport.Conn) *link { return &link{c, make(chan byte, 2*maxBatch)} }

// transmit sends packets and reports which ones the other side accepted. If the connection fails
// or a receipt does not come, it closes the connection, so that a late receipt is never taken for
// a later packet.
func (n *Node) transmit(ctx context.Context, l *link, pkts [][]byte) []bool {
	accepted := make([]bool, len(pkts))
	for _, p := range pkts {
		if err := l.Send(p); err != nil {
			l.Close()
			return accepted
		}
	}
	timeout := time.NewTimer(time.Minute)
	defer timeout.Stop()
	for i := range pkts {
		select {
		case r := <-l.receipts:
			accepted[i] = r == transport.Accepted[0]
		case <-timeout.C:
			l.Close()
			return accepted
		case <-ctx.Done():
			return accepted
		}
	}
	return accepted
}

var errOffline = errors.New("relay is offline")

// connect returns the connection to reach a contact: the relay's, or in direct mode one to the
// contact, dialed if needed.
func (n *Node) connect(ctx context.Context, fp identity.Fingerprint, address string) (*link, error) {
	n.mu.Lock()
	l, viaRelay := n.relay, n.cfg.Relay != ""
	if !viaRelay {
		l = n.peers[fp]
	}
	n.mu.Unlock()
	switch {
	case l != nil:
		return l, nil
	case viaRelay:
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
	l = newLink(c)
	n.mu.Lock()
	n.peers[fp] = l
	n.mu.Unlock()
	go func() {
		n.serve(l)
		n.mu.Lock()
		if n.peers[fp] == l {
			delete(n.peers, fp)
		}
		n.mu.Unlock()
	}()
	return l, nil
}

// serve reads from a connection until it fails. Every packet is answered with a receipt once it
// is saved; receipts for our own packets go to transmit.
func (n *Node) serve(l *link) error {
	defer l.Close()
	for {
		l.SetReadDeadline(time.Now().Add(relay.Timeout))
		p, err := l.Recv()
		if err != nil {
			return err
		}
		switch {
		case len(p) == 0: // keep-alive
		case len(p) == 1:
			select {
			case l.receipts <- p[0]:
			default:
			}
		default:
			receipt := transport.Accepted
			if err := n.receive(p); errors.Is(err, errRefused) {
				receipt = transport.Refused
			} else if err != nil {
				return err // no receipt: the packet comes again
			}
			if err := l.Send(receipt); err != nil {
				return err
			}
		}
	}
}

// errRefused: the packet may be accepted later, e.g. once its sender is added as a contact.
var errRefused = errors.New("refused")

// receive handles one incoming packet. Invalid packets are dropped; those from people who are not
// contacts are refused. The other error is failing to save one that was accepted.
func (n *Node) receive(raw []byte) error {
	p, err := protocol.Parse(raw)
	if err != nil || p.To != n.me {
		return nil
	}
	n.mu.Lock()
	c := n.st.Contacts[p.From]
	if c == nil {
		n.mu.Unlock()
		n.cfg.Logf("refused a packet from %s, who is not a contact", p.From)
		return errRefused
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
func (n *Node) relayLoop(ctx context.Context, addr, key string) {
	for wait := time.Second; ; wait = min(2*wait, time.Minute) {
		start := time.Now()
		err := n.relaySession(ctx, addr, key)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			wait = time.Second
		}
		n.problem(fmt.Errorf("relay: %w; reconnecting in %s", err, wait))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (n *Node) relaySession(ctx context.Context, addr, key string) error {
	dctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	c, err := transport.Dial(dctx, addr, n.cfg.Socks)
	if err != nil {
		return err
	}
	defer context.AfterFunc(ctx, func() { c.Close() })()
	c.SetDeadline(time.Now().Add(time.Minute))
	if err := relay.Login(c, n.id, []byte(key)); err != nil {
		c.Close()
		return err
	}
	c.SetDeadline(time.Time{})
	n.problem(nil)
	n.cfg.Logf("relay: connected to %s", addr)
	l := newLink(c)
	n.mu.Lock()
	n.relay = l
	n.mu.Unlock()
	n.kick()
	go func() {
		for t := time.NewTicker(relay.Heartbeat); c.Send(nil) == nil; <-t.C {
		}
	}()
	err = n.serve(l)
	n.mu.Lock()
	if n.relay == l {
		n.relay = nil
	}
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
	n.st.Address, n.listening, n.netErr = public, true, ""
	n.save()
	n.mu.Unlock()
	n.cfg.Logf("listening for peers at %s", public)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go n.serve(newLink(transport.NewConn(c)))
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
	n.relay, n.listening = nil, false
}

// SetRelay switches to relay mode through addr, logging in with the relay's access key, or to
// direct mode if addr is empty. The choice is saved in the profile, and Run reconnects.
func (n *Node) SetRelay(addr, key string) error {
	if addr = strings.TrimSpace(addr); addr != "" {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("relay address: %w", err)
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.st.Relay, n.st.RelayKey = addr, key
	n.cfg.Relay, n.cfg.RelayKey = addr, key
	select {
	case n.reset <- struct{}{}:
	default:
	}
	return n.save()
}
