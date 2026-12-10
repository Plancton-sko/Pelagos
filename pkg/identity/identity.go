// Package identity covers what users see of keys: fingerprints, contact codes and safety numbers.
package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// Fingerprint is the SHA-256 of an Ed25519 identity public key. Packets are addressed by it.
type Fingerprint [32]byte

// Of returns the fingerprint of an identity public key.
func Of(pub ed25519.PublicKey) Fingerprint { return sha256.Sum256(pub) }

func (f Fingerprint) String() string { return hex.EncodeToString(f[:]) }

// MarshalText and UnmarshalText encode fingerprints as hex, also as JSON map keys.
func (f Fingerprint) MarshalText() ([]byte, error) { return []byte(f.String()), nil }

func (f *Fingerprint) UnmarshalText(b []byte) (err error) {
	*f, err = ParseFingerprint(string(b))
	return err
}

// ParseFingerprint decodes a hex fingerprint.
func ParseFingerprint(s string) (f Fingerprint, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(f) {
		return f, fmt.Errorf("identity: invalid fingerprint %q", s)
	}
	return Fingerprint(b), nil
}

// Code is the text a user hands to a contact: the hex public key, plus "@host:port" when the user
// accepts direct peer-to-peer connections.
func Code(pub ed25519.PublicKey, address string) string {
	if address == "" {
		return hex.EncodeToString(pub)
	}
	return hex.EncodeToString(pub) + "@" + address
}

// ParseCode splits a contact code into the public key and the optional address.
func ParseCode(code string) (ed25519.PublicKey, string, error) {
	key, address, _ := strings.Cut(strings.TrimSpace(code), "@")
	pub, err := hex.DecodeString(key)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, "", fmt.Errorf("identity: invalid contact code")
	}
	return pub, address, nil
}

// SafetyNumber is the 60-digit number two people compare, on screen or aloud, to rule out a
// man-in-the-middle swapping keys when contact codes were exchanged. Each half comes from one key
// only, so an attacker must find a ~100-bit second preimage for it; halves are sorted so both
// sides display the same number.
func SafetyNumber(a, b ed25519.PublicKey) string {
	halves := []string{digits(a), digits(b)}
	slices.Sort(halves)
	return strings.Join(halves, " ")
}

func digits(pub ed25519.PublicKey) string {
	h := sha512.Sum512(append([]byte("palagos-v1-safety-number"), pub...))
	groups := make([]string, 6)
	for i := range groups {
		v := binary.BigEndian.Uint64(append([]byte{0, 0, 0}, h[i*5:i*5+5]...))
		groups[i] = fmt.Sprintf("%05d", v%100000)
	}
	return strings.Join(groups, " ")
}
