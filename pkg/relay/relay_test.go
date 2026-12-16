package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"palagos/pkg/identity"
	"palagos/pkg/protocol"
	"palagos/pkg/transport"
)

func start(t *testing.T, path string, key []byte) (addr string, stop func()) {
	r, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	r.Key = key
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go r.Serve(l)
	go func() { r.Maintain(ctx); close(done) }()
	return l.Addr().String(), func() { l.Close(); cancel(); <-done }
}

func login(t *testing.T, addr string, u user, key []byte) *transport.Conn {
	c, err := transport.Dial(context.Background(), addr, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := Login(c, u.id, key); err != nil {
		t.Fatal(err)
	}
	return c
}

func recv(t *testing.T, c *transport.Conn, timeout time.Duration) []byte {
	c.SetReadDeadline(time.Now().Add(timeout))
	p, err := c.Recv()
	if err != nil {
		return nil
	}
	return p
}

type user struct {
	id  ed25519.PrivateKey
	pub ed25519.PublicKey
	fp  identity.Fingerprint
}

func newUser() user {
	pub, id, _ := ed25519.GenerateKey(nil)
	return user{id, pub, identity.Of(pub)}
}

func data(from, to user, body ...byte) []byte {
	return (&protocol.Packet{Type: protocol.TypeData, From: from.fp, To: to.fp, Body: body}).Marshal()
}

func initPkt(from, to user) []byte {
	return protocol.Initiate(from.id, to.pub, uint64(time.Now().UnixNano())).Init
}

func allowPkt(owner user, contacts ...user) []byte {
	var body []byte
	for _, c := range contacts {
		body = append(body, c.fp[:]...)
	}
	return (&protocol.Packet{Type: protocol.TypeAllow, From: owner.fp, To: owner.fp, Body: body}).Marshal()
}

// send writes a packet and returns the relay's receipt.
func send(t *testing.T, c *transport.Conn, pkt []byte) []byte {
	t.Helper()
	if err := c.Send(pkt); err != nil {
		t.Fatal(err)
	}
	return recv(t, c, time.Second)
}

func accepted(t *testing.T, c *transport.Conn, pkt []byte) bool {
	t.Helper()
	switch got := send(t, c, pkt); {
	case bytes.Equal(got, transport.Accepted):
		return true
	case bytes.Equal(got, transport.Refused):
		return false
	default:
		t.Fatalf("expected a receipt, got %x", got)
		return false
	}
}

// allow registers who may send to the owner of c, which starts delivery on c.
func allow(t *testing.T, c *transport.Conn, owner user, contacts ...user) {
	t.Helper()
	if !accepted(t, c, allowPkt(owner, contacts...)) {
		t.Fatal("allow list refused")
	}
}

// allowAndReceive registers owner's contacts on c and expects pkt to be delivered. Delivery
// starts at once, while the list's receipt waits for the disk: they may come in either order.
func allowAndReceive(t *testing.T, c *transport.Conn, pkt []byte, owner user, contacts ...user) {
	t.Helper()
	c.Send(allowPkt(owner, contacts...))
	got := [][]byte{recv(t, c, time.Second), recv(t, c, time.Second)}
	has := func(want []byte) bool {
		return slices.ContainsFunc(got, func(p []byte) bool { return bytes.Equal(p, want) })
	}
	if !has(pkt) || !has(transport.Accepted) {
		t.Fatalf("got %x, want the packet and the allow list's receipt", got)
	}
}

func TestStoreAndForwardUntilAcked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mailbox.json")
	addr, stop := start(t, path, nil)
	alice, bob := newUser(), newUser()
	pkt := data(alice, bob, 'x')

	a := login(t, addr, alice, nil)
	b := login(t, addr, bob, nil)
	allow(t, b, bob, alice)
	b.Close()
	if !accepted(t, a, pkt) {
		t.Fatal("packet from a contact refused")
	}
	if saved, _ := os.ReadFile(path); !bytes.Contains(saved, []byte(`"Allow"`)) || len(saved) < len(pkt) {
		t.Fatal("receipt sent before the packet was on disk")
	}
	stop() // the mailbox survives a relay restart
	addr, stop = start(t, path, nil)
	defer stop()

	c := login(t, addr, bob, nil)
	if got := recv(t, c, 300*time.Millisecond); got != nil {
		t.Fatalf("delivered before this connection sent its allow list (an old one was on disk): %x", got)
	}
	allowAndReceive(t, c, pkt, bob, alice)
	c.Close() // not acknowledged: delivered again
	c = login(t, addr, bob, nil)
	allowAndReceive(t, c, pkt, bob, alice)
	c.Send(transport.Accepted)
	time.Sleep(100 * time.Millisecond)
	c.Close()
	c = login(t, addr, bob, nil)
	allow(t, c, bob, alice)
	if got := recv(t, c, 200*time.Millisecond); got != nil {
		t.Fatalf("acknowledged packet delivered again: %x", got)
	}
}

// Alice writes to Bob before he has added her: her handshake waits at the relay until he does,
// so neither his first login nor her being a stranger loses it.
func TestStrangersInitWaitsForTheAllowList(t *testing.T) {
	addr, stop := start(t, "", nil)
	defer stop()
	alice, bob, carol, eve := newUser(), newUser(), newUser(), newUser()
	a := login(t, addr, alice, nil)

	hello := initPkt(alice, bob) // Bob has never logged in
	if !accepted(t, a, hello) {
		t.Fatal("first Init for someone who never logged in refused")
	}
	if accepted(t, a, data(alice, bob)) {
		t.Fatal("data packet from a stranger accepted")
	}
	forged, _ := protocol.Parse(initPkt(eve, bob)) // signed by Eve, sent in Alice's name
	forged.From = alice.fp
	if accepted(t, a, forged.Marshal()) {
		t.Fatal("Init with a signature that is not the sender's accepted")
	}

	b := login(t, addr, bob, nil)
	allow(t, b, bob, carol) // Alice is not a contact yet
	if got := recv(t, b, 300*time.Millisecond); got != nil {
		t.Fatalf("stranger's Init delivered: %x", got)
	}
	allowAndReceive(t, b, hello, bob, carol, alice) // the held Init goes out once Alice is added
}

func TestSpoofedSenderAndBadLoginRejected(t *testing.T) {
	addr, stop := start(t, "", []byte("relay key"))
	defer stop()
	eve, alice, bob := newUser(), newUser(), newUser()
	allow(t, login(t, addr, bob, []byte("relay key")), bob, alice)
	if accepted(t, login(t, addr, eve, []byte("relay key")), data(alice, bob)) {
		t.Fatal("relay accepted a packet with a forged sender")
	}

	for _, attempt := range []struct {
		u   user
		key string
		sig bool
	}{{bob, "relay key", false}, {eve, "wrong key", true}, {eve, "", true}} {
		raw, _ := transport.Dial(context.Background(), addr, "")
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(time.Second))
		var err error
		if attempt.sig {
			err = Login(raw, attempt.u.id, []byte(attempt.key))
		} else { // claims Bob without his key
			raw.Recv()
			raw.Send(append(attempt.u.pub, make([]byte, ed25519.SignatureSize)...))
			_, err = raw.Recv()
		}
		if err == nil {
			t.Fatalf("login %+v succeeded", attempt)
		}
	}
}

// route drives the relay without a network: c is nil, as is a registered owner's connection.
func route(r *Relay, from user, pkt []byte) bool { return r.route(nil, from.pub, pkt) > 0 }

func TestContactLimits(t *testing.T) {
	r, _ := New("")
	bob := newUser()
	contacts := []user{newUser(), newUser(), newUser(), newUser()}
	if !route(r, bob, allowPkt(bob, contacts...)) {
		t.Fatal("allow list refused")
	}
	b := r.boxes[bob.fp]
	b.Seen = time.Now()

	for i := range SenderQuota + 1 {
		if ok := route(r, contacts[0], data(contacts[0], bob, byte(i))); ok != (i < SenderQuota) {
			t.Fatalf("packet %d from one contact: accepted=%v", i, ok)
		}
	}
	for _, s := range contacts[1:] {
		for range SenderQuota {
			route(r, s, data(s, bob))
		}
	}
	if len(b.Queue) != MailboxSize || route(r, contacts[1], data(contacts[1], bob)) {
		t.Fatalf("queue holds %d packets; a full mailbox must refuse new ones", len(b.Queue))
	}
	if !bytes.Equal(b.Queue[0].Packet, data(contacts[0], bob, 0)) {
		t.Fatal("a queued packet was evicted")
	}
	carol := newUser() // has room
	route(r, carol, allowPkt(carol, contacts[0]))
	if route(r, contacts[0], data(contacts[0], carol, make([]byte, protocol.MaxPacket)...)) {
		t.Fatal("oversized packet accepted")
	}
	if route(r, contacts[0], (&protocol.Packet{Type: protocol.TypeAllow, From: contacts[0].fp, To: carol.fp}).Marshal()) {
		t.Fatal("allow list for someone else accepted")
	}
	if !route(r, contacts[0], data(contacts[0], carol)) {
		t.Fatal("packet from a contact with room refused")
	}

	r.size = MaxBytes - MaxHeldBytes // no room left for contacts
	dave := newUser()
	if route(r, contacts[0], data(contacts[0], carol)) || route(r, dave, allowPkt(dave)) {
		t.Fatal("packet or allow list accepted beyond the contacts' share of MaxBytes")
	}
}

// A flood of throwaway identities can fill the strangers' share, never the contacts'.
func TestStrangerLimits(t *testing.T) {
	r, _ := New("")
	bob, alice := newUser(), newUser()
	route(r, bob, allowPkt(bob, alice))

	stranger := newUser()
	for i := range StrangerQuota + 1 {
		if ok := route(r, stranger, initPkt(stranger, bob)); ok != (i < StrangerQuota) {
			t.Fatalf("Init %d from one stranger: accepted=%v", i, ok)
		}
	}
	for range 500 { // Sybil identities
		s := newUser()
		route(r, s, initPkt(s, bob))
	}
	if n := r.boxes[bob.fp].count(func(it Item) bool { return it.Stranger }); n != MaxHeld {
		t.Fatalf("%d strangers' packets in one mailbox, want %d", n, MaxHeld)
	}
	r.held = MaxHeldBytes // the strangers' share is full everywhere
	if s := newUser(); route(r, s, initPkt(s, newUser())) {
		t.Fatal("stranger's Init accepted beyond MaxHeldBytes")
	}
	if !route(r, alice, data(alice, bob)) {
		t.Fatal("a contact was refused because strangers filled their share")
	}
}

func TestExpiryAndAccounting(t *testing.T) {
	r, _ := New("")
	bob, alice, stranger := newUser(), newUser(), newUser()
	route(r, bob, allowPkt(bob, alice))
	b := r.boxes[bob.fp]
	b.Seen = time.Now()
	for i := range 3 {
		route(r, alice, data(alice, bob, byte(i)))
	}
	route(r, stranger, initPkt(stranger, bob))
	if r.held == 0 || r.size <= boxCost+32 {
		t.Fatalf("accounting: size %d, held %d", r.size, r.held)
	}

	r.dirty = false
	r.expire()
	if r.dirty {
		t.Fatal("expiring nothing marked the mailboxes for saving")
	}
	for i := range b.Queue {
		b.Queue[i].At = time.Now().Add(-MailboxTTL - time.Minute)
	}
	b.sent = 1 // written to Bob's connection, its receipt still due
	r.expire()
	if len(b.Queue) != 1 || !bytes.Equal(b.Queue[0].Packet, data(alice, bob, 0)) {
		t.Fatalf("expiry kept %d packets; it must keep only the one in flight", len(b.Queue))
	}
	r.account(b.Queue[0], -1)
	b.Queue, b.sent = nil, 0
	if r.held != 0 || r.size != boxCost+32 {
		t.Fatalf("accounting after expiry: size %d, held %d", r.size, r.held)
	}

	b.Seen = time.Now().Add(-forget - time.Hour)
	r.expire()
	if r.boxes[bob.fp] != nil || r.size != 0 {
		t.Fatal("a long-idle empty mailbox was kept, or its allow list still counted")
	}
}

func TestRateLimit(t *testing.T) {
	addr, stop := start(t, "", nil)
	defer stop()
	alice, bob := newUser(), newUser()
	allow(t, login(t, addr, bob, nil), bob, alice)
	a := login(t, addr, alice, nil)
	for i := range Burst + 50 {
		a.Send(data(alice, bob, byte(i), byte(i>>8)))
	}
	var receipts []byte
	for range Burst + 50 {
		receipts = append(receipts, recv(t, a, time.Second)...)
	}
	if refused := bytes.Count(receipts, transport.Refused); refused < 40 || len(receipts) != Burst+50 {
		t.Fatalf("%d receipts, %d refused: a burst beyond %d packets must be refused", len(receipts), refused, Burst)
	}
}

func TestNoReceiptBeforeDisk(t *testing.T) {
	dir := t.TempDir()
	addr, stop := start(t, filepath.Join(dir, "mailbox.json"), nil)
	defer stop()
	os.Chmod(dir, 0o500) // saving fails
	defer os.Chmod(dir, 0o700)
	alice, bob := newUser(), newUser()
	a := login(t, addr, alice, nil)
	a.Send(allowPkt(alice, bob))
	if got := recv(t, a, 300*time.Millisecond); got != nil {
		t.Fatalf("receipt %x for a change that could not be saved", got)
	}
}

func FuzzRoute(f *testing.F) {
	bob, alice := newUser(), newUser()
	f.Add(initPkt(alice, bob))
	f.Add(data(alice, bob, 1, 2, 3))
	f.Add(allowPkt(alice, bob))
	f.Fuzz(func(t *testing.T, pkt []byte) {
		r, _ := New("")
		route(r, bob, allowPkt(bob, alice))
		route(r, alice, pkt) // must not panic
		if len(pkt) >= protocol.PrefixSize {
			pkt = slices.Clone(pkt)
			copy(pkt[10:42], alice.fp[:]) // in Alice's name, so it gets past the sender check
			route(r, alice, pkt)
		}
		r.expire()
		if r.size < 0 || r.held < 0 {
			t.Fatalf("accounting went negative: size %d, held %d", r.size, r.held)
		}
	})
}
