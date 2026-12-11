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

func login(t *testing.T, addr string, id ed25519.PrivateKey, key []byte) *transport.Conn {
	c, err := transport.Dial(context.Background(), addr, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := Login(c, id, key); err != nil {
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

func key() (ed25519.PrivateKey, identity.Fingerprint) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	return priv, identity.Of(pub)
}

func data(from, to identity.Fingerprint, body ...byte) []byte {
	return (&protocol.Packet{Type: protocol.TypeData, From: from, To: to, Body: body}).Marshal()
}

// send writes a packet and returns the relay's receipt.
func send(t *testing.T, c *transport.Conn, pkt []byte) []byte {
	t.Helper()
	if err := c.Send(pkt); err != nil {
		t.Fatal(err)
	}
	return recv(t, c, time.Second)
}

// allow lists who may send to the owner of c.
func allow(t *testing.T, c *transport.Conn, owner identity.Fingerprint, senders ...identity.Fingerprint) {
	t.Helper()
	body := slices.Concat(slices.Collect(func(yield func([]byte) bool) {
		for _, s := range senders {
			yield(s[:])
		}
	})...)
	if got := send(t, c, (&protocol.Packet{Type: protocol.TypeAllow, From: owner, To: owner, Body: body}).Marshal()); !bytes.Equal(got, transport.Accepted) {
		t.Fatalf("allow list refused: %x", got)
	}
}

func TestStoreAndForwardUntilAcked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mailbox.json")
	addr, stop := start(t, path, nil)
	alice, aliceFP := key()
	bob, bobFP := key()
	pkt := data(aliceFP, bobFP, 'x')

	a := login(t, addr, alice, nil)
	b := login(t, addr, bob, nil)
	allow(t, b, bobFP) // no contacts yet
	if got := send(t, a, pkt); !bytes.Equal(got, transport.Refused) {
		t.Fatal("packet accepted for a user who did not allow the sender")
	}
	allow(t, b, bobFP, aliceFP)
	b.Close()
	if got := send(t, a, pkt); !bytes.Equal(got, transport.Accepted) {
		t.Fatalf("receipt %x", got)
	}
	if saved, _ := os.ReadFile(path); !bytes.Contains(saved, []byte(`"Allow"`)) || len(saved) < len(pkt) {
		t.Fatal("receipt sent before the packet was on disk")
	}
	stop() // the mailbox survives a relay restart
	addr, stop = start(t, path, nil)
	defer stop()

	c := login(t, addr, bob, nil)
	if got := recv(t, c, time.Second); !bytes.Equal(got, pkt) {
		t.Fatalf("got %x", got)
	}
	c.Close() // not acknowledged: delivered again
	c = login(t, addr, bob, nil)
	if got := recv(t, c, time.Second); !bytes.Equal(got, pkt) {
		t.Fatalf("redelivery got %x", got)
	}
	c.Send(transport.Accepted)
	time.Sleep(100 * time.Millisecond)
	c.Close()
	if got := recv(t, login(t, addr, bob, nil), 200*time.Millisecond); got != nil {
		t.Fatalf("acknowledged packet delivered again: %x", got)
	}
}

func TestSpoofedSenderAndBadLoginRejected(t *testing.T) {
	addr, stop := start(t, "", []byte("relay key"))
	defer stop()
	eve, _ := key()
	_, aliceFP := key()
	bob, bobFP := key()
	allow(t, login(t, addr, bob, []byte("relay key")), bobFP, aliceFP)
	if got := send(t, login(t, addr, eve, []byte("relay key")), data(aliceFP, bobFP)); !bytes.Equal(got, transport.Refused) {
		t.Fatal("relay accepted a packet with a forged sender")
	}

	for _, attempt := range []struct {
		id  ed25519.PrivateKey
		key string
		sig bool
	}{{bob, "relay key", false}, {eve, "wrong key", true}, {eve, "", true}} {
		raw, _ := transport.Dial(context.Background(), addr, "")
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(time.Second))
		var err error
		if attempt.sig {
			err = Login(raw, attempt.id, []byte(attempt.key))
		} else { // claims Bob without his key
			raw.Recv()
			raw.Send(append(attempt.id.Public().(ed25519.PublicKey), make([]byte, ed25519.SignatureSize)...))
			_, err = raw.Recv()
		}
		if err == nil {
			t.Fatalf("login %+v succeeded", attempt)
		}
	}
}

func TestMailboxLimits(t *testing.T) {
	r, _ := New("")
	_, bobFP := key()
	senders := make([]identity.Fingerprint, 5)
	for i := range senders {
		_, senders[i] = key()
	}
	b := r.box(bobFP)
	b.Allow, b.Seen = senders[:4], time.Now() // as after Bob's login

	for i := range SenderQuota + 1 {
		if accepted := r.route(senders[0], data(senders[0], bobFP, byte(i))) > 0; accepted != (i < SenderQuota) {
			t.Fatalf("packet %d from one sender: accepted=%v", i, accepted)
		}
	}
	if r.route(senders[4], data(senders[4], bobFP)) > 0 {
		t.Fatal("packet from a sender not in the allow list accepted")
	}
	_, carolFP := key()
	if r.route(senders[4], data(senders[4], carolFP)) == 0 {
		t.Fatal("packet for a user who has not registered contacts yet refused")
	}
	r.drop(r.boxes[carolFP], 1) // keep the size checks below about Bob
	for _, s := range senders[1:4] {
		for range SenderQuota {
			r.route(s, data(s, bobFP))
		}
	}
	if len(b.Queue) != MailboxSize || r.route(senders[1], data(senders[1], bobFP)) > 0 {
		t.Fatalf("queue holds %d packets; a full mailbox must refuse new ones", len(b.Queue))
	}
	if !bytes.Equal(b.Queue[0].Packet, data(senders[0], bobFP, 0)) {
		t.Fatal("a queued packet was evicted")
	}

	b.Queue[0].At = time.Now().Add(-MailboxTTL - time.Minute)
	r.expire()
	if len(b.Queue) != MailboxSize-1 {
		t.Fatal("expired packet kept")
	}
	for i := range b.Queue {
		b.Queue[i].At = time.Time{}
	}
	r.expire()
	if r.size != 0 || r.boxes[bobFP] == nil {
		t.Fatal("size accounting, or a recently seen user's mailbox was deleted")
	}
	b.Seen = time.Now().Add(-forget - time.Hour)
	r.expire()
	if r.boxes[bobFP] != nil {
		t.Fatal("a long-idle empty mailbox was kept")
	}

	r.box(bobFP).Allow = senders
	r.size = MaxBytes // full relay
	if r.route(senders[0], data(senders[0], bobFP)) > 0 {
		t.Fatal("packet accepted beyond MaxBytes")
	}
}
