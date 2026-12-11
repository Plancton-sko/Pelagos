package client

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"palagos/pkg/identity"
	"palagos/pkg/protocol"
	"palagos/pkg/transport"
)

// These tests drive the engine without a network: deliver hands one node's outgoing packets
// straight to the other's receive.

func newNode(t *testing.T, path string) *Node {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), "state.json")
	}
	n, err := Open(Config{State: path, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

func befriend(t *testing.T, a, b *Node) {
	t.Helper()
	if _, err := a.AddContact("b", b.Code()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.AddContact("a", a.Code()); err != nil {
		t.Fatal(err)
	}
}

// take returns the packets from waiting for to, and marks them as accepted, like a successful flush.
func take(from, to *Node) [][]byte {
	from.mu.Lock()
	defer from.mu.Unlock()
	c := from.st.Contacts[to.me]
	pkts, msgs := from.outgoing(to.me, c)
	for _, i := range msgs {
		if i < 0 {
			c.Queue = c.Queue[1:]
		} else {
			c.Messages[i].Sent = true
			delete(c.Sealed, i)
		}
	}
	from.save()
	return pkts
}

func deliver(from, to *Node) {
	for _, p := range take(from, to) {
		to.receive(p)
	}
}

func texts(t *testing.T, n *Node, peer *Node) []string {
	t.Helper()
	msgs, err := n.Messages(peer.me)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range msgs {
		if !m.Out {
			out = append(out, m.Text)
		}
	}
	return out
}

func sessions(n, peer *Node) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.st.Contacts[peer.me].Sessions)
}

func TestRetransmittedInitGetsTheSameResp(t *testing.T) {
	a, b := newNode(t, ""), newNode(t, "")
	befriend(t, a, b)
	a.Send(b.me, "hi")
	init := take(a, b)[0]
	b.receive(init)
	b.receive(init) // the relay delivers at least once
	resps := take(b, a)
	if len(resps) != 1 || sessions(b, a) != 1 {
		t.Fatalf("got %d responses and %d sessions, want 1 of each", len(resps), sessions(b, a))
	}
	b.receive(init) // a retransmits: our Resp was lost
	again := take(b, a)
	if len(again) != 1 || !bytes.Equal(again[0], resps[0]) || sessions(b, a) != 1 {
		t.Fatal("a retransmitted Init must get the same Resp")
	}
	a.receive(again[0])
	deliver(a, b)
	if got := texts(t, b, a); len(got) != 1 || got[0] != "hi" {
		t.Fatalf("b received %q", got)
	}
}

func TestPacketsFromStrangersAreDropped(t *testing.T) {
	a, b, eve := newNode(t, ""), newNode(t, ""), newNode(t, "")
	befriend(t, a, b)
	eve.AddContact("b", b.Code()) // b never added eve
	eve.Send(b.me, "spam")
	for _, p := range take(eve, b) {
		b.receive(p)
	}
	if len(b.Contacts()) != 1 {
		t.Fatal("a packet from a stranger created a contact")
	}
	if _, err := a.AddContact("me", a.Code()); err == nil {
		t.Fatal("added own code as a contact")
	}
}

// A crash after encrypting but before the packet is accepted must not reuse a message key: the
// packet is saved before anything leaves, and the retry sends that same packet.
func TestCrashBeforeWriteDoesNotReuseKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.json")
	a, b := newNode(t, path), newNode(t, "")
	befriend(t, a, b)
	a.Send(b.me, "first")
	deliver(a, b) // Init
	deliver(b, a) // Resp
	a.mu.Lock()
	lost, _ := a.outgoing(b.me, a.st.Contacts[b.me]) // encrypted, maybe sent, then the process dies
	a.mu.Unlock()
	a.Close() // the process died

	a = newNode(t, path)
	retry := take(a, b)
	if len(lost) != 1 || len(retry) != 1 {
		t.Fatalf("got %d and %d packets", len(lost), len(retry))
	}
	if !bytes.Equal(lost[0], retry[0]) {
		t.Fatal("the retry encrypted the message again")
	}
	b.receive(lost[0])
	b.receive(retry[0]) // both copies arrive: the duplicate is discarded
	a.Send(b.me, "second")
	deliver(a, b)
	if got := texts(t, b, a); strings.Join(got, ",") != "first,second" {
		t.Fatalf("b received %q", got)
	}
}

// A contact who lost their state (reinstall) starts over with a new handshake.
func TestPeerReinstall(t *testing.T) {
	a, b := newNode(t, ""), newNode(t, "")
	befriend(t, a, b)
	a.Send(b.me, "before")
	deliver(a, b)
	deliver(b, a)
	deliver(a, b)

	b2, err := Open(Config{State: filepath.Join(t.TempDir(), "b.json"), Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	b2.st.Seed, b2.id, b2.me = b.st.Seed, b.id, b.me // same identity, empty state
	b2.AddContact("a", a.Code())
	b2.Send(a.me, "after reinstall")
	deliver(b2, a) // new Init
	deliver(a, b2) // Resp
	deliver(b2, a) // message
	a.Send(b2.me, "welcome back")
	deliver(a, b2)
	if got := texts(t, a, b2); len(got) != 1 || got[0] != "after reinstall" {
		t.Fatalf("a received %q", got)
	}
	if got := texts(t, b2, a); len(got) != 1 || got[0] != "welcome back" {
		t.Fatalf("b received %q", got)
	}
}

// Handshakes that cross (both send first) leave both sessions usable and converge on one.
func TestCrossedHandshakes(t *testing.T) {
	a, b := newNode(t, ""), newNode(t, "")
	befriend(t, a, b)
	a.Send(b.me, "from a")
	b.Send(a.me, "from b")
	initA, initB := take(a, b), take(b, a)
	for _, p := range initA {
		b.receive(p)
	}
	for _, p := range initB {
		a.receive(p)
	}
	for range 3 {
		deliver(a, b)
		deliver(b, a)
	}
	if sessions(a, b) != 2 || sessions(b, a) != 2 {
		t.Fatalf("sessions: %d and %d", sessions(a, b), sessions(b, a))
	}
	a.mu.Lock()
	ea := a.st.Contacts[b.me].newest().Epoch
	a.mu.Unlock()
	b.mu.Lock()
	eb := b.st.Contacts[a.me].newest().Epoch
	b.mu.Unlock()
	if ea != eb {
		t.Fatal("the two sides send on different sessions")
	}
	if got := texts(t, b, a); len(got) != 1 || got[0] != "from a" {
		t.Fatalf("b received %q", got)
	}
	if got := texts(t, a, b); len(got) != 1 || got[0] != "from b" {
		t.Fatalf("a received %q", got)
	}
}

func TestFindAndValidation(t *testing.T) {
	a, b := newNode(t, ""), newNode(t, "")
	befriend(t, a, b)
	if fp, err := a.Find("B"); err != nil || fp != b.me {
		t.Fatal("find by name is not case-insensitive")
	}
	if fp, err := a.Find(b.me.String()); err != nil || fp != b.me {
		t.Fatal("find by fingerprint failed")
	}
	if err := a.Send(b.me, "   "); err == nil {
		t.Fatal("empty message accepted")
	}
	if err := a.Send(identity.Fingerprint{}, "x"); err == nil {
		t.Fatal("message to unknown contact accepted")
	}
	if _, err := a.AddContact(" ", b.Code()); err == nil {
		t.Fatal("empty name accepted")
	}
}

// Without a connection nothing is encrypted: offline retries used to open a gap in the ratchet each
// time, until the receiver refused to skip that many keys and the session broke.
func TestOfflineRetriesDoNotBreakTheSession(t *testing.T) {
	a, b := newNode(t, ""), newNode(t, "")
	befriend(t, a, b)
	a.cfg.Relay = "relay.invalid:1" // never connected
	a.Send(b.me, "1")
	for range 3 {
		a.flush(context.Background())
	}
	if c := a.st.Contacts[b.me]; c.Pending != nil || len(c.Queue) > 0 {
		t.Fatal("handshake started without a connection")
	}
	deliver(a, b)
	deliver(b, a)
	deliver(a, b)
	a.Send(b.me, "2")
	for range 1100 {
		a.flush(context.Background())
	}
	deliver(a, b)
	if got := texts(t, b, a); strings.Join(got, ",") != "1,2" {
		t.Fatalf("b received %q", got)
	}
}

func TestProfileSafety(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	newNode(t, path)
	if _, err := Open(Config{State: path}); err == nil {
		t.Fatal("a second process opened a profile in use")
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	os.WriteFile(empty, nil, 0o600)
	if _, err := Open(Config{State: empty}); err == nil {
		t.Fatal("an empty state file was replaced by a new identity")
	}
}

func TestContactAndMessageLimits(t *testing.T) {
	a, b, c := newNode(t, ""), newNode(t, ""), newNode(t, "")
	befriend(t, a, b)
	if _, err := a.AddContact("B", c.Code()); err == nil {
		t.Fatal("two contacts with the same name")
	}
	if _, err := a.AddContact("b", b.Code()); err != nil {
		t.Fatal("re-adding a contact under its own name failed")
	}
	if err := a.Send(b.me, strings.Repeat("x", MaxMessage+1)); err == nil {
		t.Fatal("oversized message accepted")
	}
	if err := a.Send(b.me, strings.Repeat("x", MaxMessage)); err != nil {
		t.Fatal(err)
	}
	deliver(a, b)
	deliver(b, a)
	deliver(a, b)
	if got := texts(t, b, a); len(got) != 1 || len(got[0]) != MaxMessage {
		t.Fatal("largest message not delivered")
	}
}

// A packet the relay refuses stays unsent and is sent again, identical, until accepted.
func TestRefusedPacketsAreResentIdentical(t *testing.T) {
	a, b := newNode(t, ""), newNode(t, "")
	befriend(t, a, b)
	a.Send(b.me, "1")
	deliver(a, b)
	deliver(b, a)
	deliver(a, b)

	near, far := net.Pipe()
	defer near.Close()
	a.cfg.Relay, a.relay = "relay", newLink(transport.NewConn(near))
	go a.serve(a.relay)
	relay, data := transport.NewConn(far), make(chan []byte, 2)
	go func() { // registers a's contacts, refuses the first message, accepts the next
		for refused := false; ; {
			p, err := relay.Recv()
			if err != nil {
				return
			}
			receipt := transport.Accepted
			if pkt, _ := protocol.Parse(p); pkt.Type == protocol.TypeData {
				data <- p
				if !refused {
					receipt, refused = transport.Refused, true
				}
			}
			relay.Send(receipt)
		}
	}()

	a.Send(b.me, "2")
	a.flush(context.Background())
	if msgs, _ := a.Messages(b.me); msgs[1].Sent {
		t.Fatal("a refused message was marked sent")
	}
	a.flush(context.Background())
	if msgs, _ := a.Messages(b.me); !msgs[1].Sent {
		t.Fatal("an accepted message was not marked sent")
	}
	first, second := <-data, <-data
	if !bytes.Equal(first, second) {
		t.Fatal("the message was encrypted again")
	}
	b.receive(second)
	if got := texts(t, b, a); strings.Join(got, ",") != "1,2" {
		t.Fatalf("b received %q", got)
	}
}
