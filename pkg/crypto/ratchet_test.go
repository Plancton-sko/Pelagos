package crypto

import (
	"encoding/json"
	"fmt"
	"testing"
)

type sealed struct{ header, ct []byte }

func pair(t *testing.T) (alice, bob *Ratchet) {
	a, aPub := NewKeyPair()
	b, bPub := NewKeyPair()
	alice, err := New(a, bPub, true)
	if err != nil {
		t.Fatal(err)
	}
	bob, err = New(b, aPub, false)
	if err != nil {
		t.Fatal(err)
	}
	return alice, bob
}

func send(r *Ratchet, text string) sealed {
	h, ct := r.Encrypt([]byte(text), []byte("ad"))
	return sealed{h, ct}
}

func recv(t *testing.T, r *Ratchet, m sealed, want string) {
	t.Helper()
	got, err := r.Decrypt(m.header, m.ct, []byte("ad"))
	if err != nil || string(got) != want {
		t.Fatalf("decrypt = %q, %v; want %q", got, err, want)
	}
}

func TestEitherSideSendsFirst(t *testing.T) {
	alice, bob := pair(t)
	recv(t, alice, send(bob, "bob first"), "bob first")
	recv(t, bob, send(alice, "alice"), "alice")

	alice, bob = pair(t)
	recv(t, bob, send(alice, "alice first"), "alice first")
	recv(t, alice, send(bob, "bob"), "bob")
}

func TestOutOfOrderAcrossRatchetSteps(t *testing.T) {
	alice, bob := pair(t)
	a1, a2 := send(alice, "a1"), send(alice, "a2")
	recv(t, bob, a2, "a2")
	b1 := send(bob, "b1") // Bob's DH turn
	recv(t, alice, b1, "b1")
	a3 := send(alice, "a3") // Alice's DH turn, a1 still undelivered from the old chain
	recv(t, bob, a3, "a3")
	recv(t, bob, a1, "a1")
}

func TestConcurrentSendsAndPersistence(t *testing.T) {
	alice, bob := pair(t)
	for i := range 5 {
		a, b := send(alice, fmt.Sprint("a", i)), send(bob, fmt.Sprint("b", i))
		recv(t, bob, a, fmt.Sprint("a", i))
		recv(t, alice, b, fmt.Sprint("b", i))
		data, _ := json.Marshal(bob) // state survives a restart
		bob = &Ratchet{}
		if err := json.Unmarshal(data, bob); err != nil {
			t.Fatal(err)
		}
	}
}

func TestForgeryAndReplayLeaveStateIntact(t *testing.T) {
	alice, bob := pair(t)
	m := send(alice, "hello")
	forged := sealed{m.header, append([]byte{}, m.ct...)}
	forged.ct[0] ^= 1
	if _, err := bob.Decrypt(forged.header, forged.ct, []byte("ad")); err == nil {
		t.Fatal("forged ciphertext accepted")
	}
	_, evil := NewKeyPair() // a forged header that would force a DH step
	if _, err := bob.Decrypt(append(evil, m.header[32:]...), m.ct, []byte("ad")); err == nil {
		t.Fatal("forged header accepted")
	}
	if _, err := bob.Decrypt(m.header, m.ct, []byte("other ad")); err == nil {
		t.Fatal("wrong associated data accepted")
	}
	recv(t, bob, m, "hello")
	if _, err := bob.Decrypt(m.header, m.ct, []byte("ad")); err == nil {
		t.Fatal("replay accepted")
	}
	recv(t, bob, send(alice, "still works"), "still works")
}

func TestSkipLimit(t *testing.T) {
	alice, bob := pair(t)
	for range MaxSkip + 1 {
		send(alice, "lost")
	}
	if _, err := bob.Decrypt(send(alice, "x").header, nil, nil); err == nil {
		t.Fatal("skipping more than MaxSkip messages accepted")
	}
}
