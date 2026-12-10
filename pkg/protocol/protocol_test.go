package protocol

import (
	"crypto/ed25519"
	"testing"

	"palagos/pkg/identity"
)

type party struct {
	id  ed25519.PrivateKey
	pub ed25519.PublicKey
	fp  identity.Fingerprint
}

func newParty() party {
	pub, id, _ := ed25519.GenerateKey(nil)
	return party{id, pub, identity.Of(pub)}
}

func handshake(t *testing.T, a, b party) (sa, sb *Session) {
	t.Helper()
	h := Initiate(a.id, b.pub, 7)
	init, err := Parse(h.Init)
	if err != nil {
		t.Fatal(err)
	}
	if sb, err = Accept(b.id, a.pub, init); err != nil {
		t.Fatal(err)
	}
	resp, _ := Parse(sb.Resp)
	if sa, err = h.Complete(b.pub, resp); err != nil {
		t.Fatal(err)
	}
	return sa, sb
}

func TestHandshakeAndMessages(t *testing.T) {
	a, b := newParty(), newParty()
	sa, sb := handshake(t, a, b)
	for i, dir := range []struct {
		from, to party
		s, r     *Session
	}{{b, a, sb, sa}, {a, b, sa, sb}, {a, b, sa, sb}, {b, a, sb, sa}} {
		p, _ := Parse(dir.s.Seal(dir.from.fp, dir.to.fp, []byte("hi")))
		if got, err := dir.r.Open(p); err != nil || string(got) != "hi" {
			t.Fatalf("message %d: %q, %v", i, got, err)
		}
	}
}

func TestHandshakeRejectsForgeries(t *testing.T) {
	a, b, eve := newParty(), newParty(), newParty()

	init, _ := Parse(Initiate(eve.id, b.pub, 1).Init)
	init.From = a.fp // Eve claims to be Alice
	if _, err := Accept(b.id, a.pub, init); err == nil {
		t.Fatal("Init signed by someone else accepted")
	}

	h := Initiate(a.id, b.pub, 1)
	init, _ = Parse(h.Init)
	init.Epoch++ // tampered prefix
	if _, err := Accept(b.id, a.pub, init); err == nil {
		t.Fatal("tampered Init accepted")
	}

	other := Initiate(a.id, b.pub, 1) // Resp to a different Init of ours
	otherInit, _ := Parse(other.Init)
	s, _ := Accept(b.id, a.pub, otherInit)
	resp, _ := Parse(s.Resp)
	if _, err := h.Complete(b.pub, resp); err == nil {
		t.Fatal("Resp to another handshake accepted")
	}
}

func TestMessageBoundToSession(t *testing.T) {
	a, b := newParty(), newParty()
	sa, sb := handshake(t, a, b)
	p, _ := Parse(sa.Seal(a.fp, b.fp, []byte("hi")))
	p.To = a.fp // header fields are authenticated
	if _, err := sb.Open(p); err == nil {
		t.Fatal("message with tampered header accepted")
	}
	p, _ = Parse(sa.Seal(a.fp, b.fp, []byte("hi")))
	p.Epoch++
	if _, err := sb.Open(p); err == nil {
		t.Fatal("message of another session accepted")
	}
}

func FuzzParse(f *testing.F) {
	a, b := newParty(), newParty()
	f.Add(Initiate(a.id, b.pub, 1).Init)
	f.Add([]byte{Version})
	f.Fuzz(func(t *testing.T, data []byte) {
		if p, err := Parse(data); err == nil {
			Accept(b.id, a.pub, p) // must not panic
		}
	})
}
