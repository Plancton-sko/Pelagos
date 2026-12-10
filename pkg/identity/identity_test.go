package identity

import (
	"crypto/ed25519"
	"testing"
)

func TestSafetyNumber(t *testing.T) {
	a, _, _ := ed25519.GenerateKey(nil)
	b, _, _ := ed25519.GenerateKey(nil)
	c, _, _ := ed25519.GenerateKey(nil)
	if SafetyNumber(a, b) != SafetyNumber(b, a) {
		t.Fatal("both sides must see the same number")
	}
	if SafetyNumber(a, b) == SafetyNumber(a, c) {
		t.Fatal("different keys gave the same number")
	}
	if n := len(SafetyNumber(a, b)); n != 60+11 {
		t.Fatalf("safety number has %d characters", n)
	}
}

func TestCode(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	for _, addr := range []string{"", "abc.onion:9090"} {
		key, got, err := ParseCode(" " + Code(pub, addr) + "\n")
		if err != nil || !key.Equal(pub) || got != addr {
			t.Fatalf("ParseCode(Code(%q)) = %x, %q, %v", addr, key, got, err)
		}
	}
	if _, _, err := ParseCode("abcd"); err == nil {
		t.Fatal("short code accepted")
	}
}
