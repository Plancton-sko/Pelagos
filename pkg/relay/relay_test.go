package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"path/filepath"
	"testing"
	"time"

	"palagos/pkg/identity"
	"palagos/pkg/protocol"
	"palagos/pkg/transport"
)

func start(t *testing.T, path string) (addr string, stop func()) {
	r, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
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

func login(t *testing.T, addr string, id ed25519.PrivateKey) *transport.Conn {
	c, err := transport.Dial(context.Background(), addr, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := Login(c, id); err != nil {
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

func TestStoreAndForwardUntilAcked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mailbox.json")
	addr, stop := start(t, path)
	alice, aliceFP := key()
	bob, bobFP := key()
	pkt := (&protocol.Packet{Type: protocol.TypeData, From: aliceFP, To: bobFP, Body: []byte("x")}).Marshal()

	if err := login(t, addr, alice).Send(pkt); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	stop() // the mailbox survives a relay restart
	addr, stop = start(t, path)
	defer stop()

	c := login(t, addr, bob)
	if got := recv(t, c, time.Second); !bytes.Equal(got, pkt) {
		t.Fatalf("got %x", got)
	}
	c.Close() // not acknowledged: delivered again
	c = login(t, addr, bob)
	if got := recv(t, c, time.Second); !bytes.Equal(got, pkt) {
		t.Fatalf("redelivery got %x", got)
	}
	Ack(c)
	time.Sleep(100 * time.Millisecond)
	c.Close()
	if got := recv(t, login(t, addr, bob), 200*time.Millisecond); got != nil {
		t.Fatalf("acknowledged packet delivered again: %x", got)
	}
}

func TestSpoofedSenderAndBadLoginRejected(t *testing.T) {
	addr, stop := start(t, "")
	defer stop()
	eve, _ := key()
	_, aliceFP := key()
	bob, bobFP := key()
	c := login(t, addr, eve)
	c.Send((&protocol.Packet{Type: protocol.TypeData, From: aliceFP, To: bobFP}).Marshal())
	if got := recv(t, login(t, addr, bob), 200*time.Millisecond); got != nil {
		t.Fatal("relay forwarded a packet with a forged sender")
	}

	raw, _ := transport.Dial(context.Background(), addr, "")
	defer raw.Close()
	raw.Recv()
	pub := bob.Public().(ed25519.PublicKey)
	raw.Send(append(pub, make([]byte, ed25519.SignatureSize)...)) // claims Bob without his key
	if got := recv(t, raw, 200*time.Millisecond); got != nil {
		t.Fatal("login without a valid signature succeeded")
	}
}

func TestMailboxLimits(t *testing.T) {
	r, _ := New("")
	_, aliceFP := key()
	_, bobFP := key()
	pkt := func(i int) []byte {
		return (&protocol.Packet{Type: protocol.TypeData, From: aliceFP, To: bobFP, Body: []byte{byte(i), byte(i >> 8)}}).Marshal()
	}
	for i := range MailboxSize + 5 {
		r.route(aliceFP, pkt(i))
	}
	b := r.boxes[bobFP]
	if len(b.queue) != MailboxSize || !bytes.Equal(b.queue[0].Packet, pkt(0)) {
		t.Fatalf("queue holds %d packets; a full mailbox must refuse new ones, not evict queued ones", len(b.queue))
	}
	if r.size != MailboxSize*len(pkt(0)) {
		t.Fatalf("size accounting: %d", r.size)
	}

	b.queue[0].At = time.Now().Add(-MailboxTTL - time.Minute)
	r.expire()
	if len(r.boxes[bobFP].queue) != MailboxSize-1 {
		t.Fatal("expired packet kept")
	}
	for i := range b.queue {
		b.queue[i].At = time.Time{}
	}
	r.expire()
	if r.boxes[bobFP] != nil || r.size != 0 {
		t.Fatal("empty offline mailbox kept")
	}

	r.size = MaxBytes // full relay
	r.route(aliceFP, pkt(0))
	if r.boxes[bobFP] != nil {
		t.Fatal("packet accepted beyond MaxBytes")
	}
}
