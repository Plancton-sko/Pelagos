// Package crypto implements the Double Ratchet (Signal specification, revision 4) over
// X25519, HKDF-SHA256, HMAC-SHA256 and ChaCha20-Poly1305. See docs/math.md.
package crypto

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	// HeaderSize is the ratchet header carried in clear with each message: DH public key, PN, N.
	HeaderSize = 32 + 4 + 4
	// Overhead is what encryption adds to a message: header, nonce and authentication tag.
	Overhead = HeaderSize + chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead
	// MaxSkip bounds how many message keys a single incoming message can make us derive and store.
	MaxSkip = 1000
	// MaxStored bounds the skipped keys kept in total; beyond it, arbitrary ones are forgotten.
	MaxStored = 2 * MaxSkip
)

// Ratchet is one side's Double Ratchet state. It is plain data so it can be persisted as JSON.
type Ratchet struct {
	DHs      []byte            // our current X25519 private key
	DHr      []byte            // the peer's current X25519 public key
	RK       []byte            // root key
	CKs, CKr []byte            // sending and receiving chain keys (nil until the chain exists)
	Ns, Nr   uint32            // message numbers in the sending and receiving chains
	PN       uint32            // length of our previous sending chain
	Skipped  map[string][]byte // keys of messages not received yet, by "DHr:N"
}

// NewKeyPair returns a fresh X25519 key pair.
func NewKeyPair() (priv, pub []byte) {
	priv = make([]byte, curve25519.ScalarSize)
	rand.Read(priv) // never fails since Go 1.24
	pub, _ = curve25519.X25519(priv, curve25519.Basepoint)
	return priv, pub
}

// New starts a ratchet from the two handshake keys. Both sides derive the same first chain from
// DH(ours, theirs): the responder sends on it, the initiator receives on it and immediately starts
// its own sending chain with a fresh key, so either side can send first.
func New(ours, theirs []byte, initiator bool) (*Ratchet, error) {
	shared, err := curve25519.X25519(ours, theirs)
	if err != nil {
		return nil, fmt.Errorf("ratchet: %w", err)
	}
	r := &Ratchet{DHs: ours, DHr: theirs, Skipped: map[string][]byte{}}
	if !initiator {
		r.RK, r.CKs = kdfRK(nil, shared)
		return r, nil
	}
	r.RK, r.CKr = kdfRK(nil, shared)
	return r, r.turn()
}

// Encrypt seals plaintext with the next sending key. The returned header must travel with the
// ciphertext; it is authenticated together with ad.
func (r *Ratchet) Encrypt(plaintext, ad []byte) (header, ciphertext []byte) {
	header, _ = curve25519.X25519(r.DHs, curve25519.Basepoint)
	header = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(header, r.PN), r.Ns)
	var mk []byte
	r.CKs, mk = kdfCK(r.CKs)
	r.Ns++
	return header, seal(mk, plaintext, slices.Concat(ad, header))
}

// Decrypt opens a message. The state only changes if the message authenticates, so forged,
// corrupted or replayed packets cannot desynchronize the session.
func (r *Ratchet) Decrypt(header, ciphertext, ad []byte) ([]byte, error) {
	if len(header) != HeaderSize {
		return nil, errors.New("ratchet: malformed header")
	}
	dh, pn, n := header[:32], binary.BigEndian.Uint32(header[32:]), binary.BigEndian.Uint32(header[36:])
	ad = slices.Concat(ad, header)
	if mk, ok := r.Skipped[skipID(dh, n)]; ok {
		pt, err := open(mk, ciphertext, ad)
		if err == nil {
			delete(r.Skipped, skipID(dh, n))
		}
		return pt, err
	}

	s, skipped := *r, map[string][]byte{}
	if !bytes.Equal(dh, s.DHr) {
		if err := s.skip(pn, skipped); err != nil {
			return nil, err
		}
		shared, err := curve25519.X25519(s.DHs, dh)
		if err != nil {
			return nil, fmt.Errorf("ratchet: %w", err)
		}
		s.DHr, s.Nr = bytes.Clone(dh), 0
		s.RK, s.CKr = kdfRK(s.RK, shared)
		if err := s.turn(); err != nil {
			return nil, err
		}
	}
	if err := s.skip(n, skipped); err != nil {
		return nil, err
	}
	if s.CKr == nil { // the responder before the initiator's first message: nothing to receive on
		return nil, errors.New("ratchet: no receiving chain")
	}
	if s.Nr != n {
		return nil, errors.New("ratchet: duplicate or expired message")
	}
	var mk []byte
	s.CKr, mk = kdfCK(s.CKr)
	s.Nr++
	pt, err := open(mk, ciphertext, ad)
	if err != nil {
		return nil, err
	}
	maps.Copy(s.Skipped, skipped)
	for k := range s.Skipped {
		if len(s.Skipped) <= MaxStored {
			break
		}
		delete(s.Skipped, k)
	}
	*r = s
	return pt, nil
}

// turn replaces our DH key and starts a new sending chain.
func (r *Ratchet) turn() error {
	priv, _ := NewKeyPair()
	shared, err := curve25519.X25519(priv, r.DHr)
	if err != nil {
		return fmt.Errorf("ratchet: %w", err)
	}
	r.DHs, r.PN, r.Ns = priv, r.Ns, 0
	r.RK, r.CKs = kdfRK(r.RK, shared)
	return nil
}

// skip derives and stores the keys of receiving-chain messages before number until.
func (r *Ratchet) skip(until uint32, into map[string][]byte) error {
	if r.CKr == nil {
		return nil
	}
	if uint64(until) > uint64(r.Nr)+MaxSkip {
		return errors.New("ratchet: too many skipped messages")
	}
	for ; r.Nr < until; r.Nr++ {
		var mk []byte
		r.CKr, mk = kdfCK(r.CKr)
		into[skipID(r.DHr, r.Nr)] = mk
	}
	return nil
}

func skipID(dh []byte, n uint32) string { return fmt.Sprintf("%x:%d", dh, n) }

// kdfRK mixes a DH output into the root key, yielding the next root key and a new chain key.
func kdfRK(rk, dh []byte) (root, chain []byte) {
	out, _ := hkdf.Key(sha256.New, dh, rk, "palagos-v1-ratchet", 64)
	return out[:32], out[32:]
}

// kdfCK advances a chain key and returns the next chain key and a one-time message key.
func kdfCK(ck []byte) (next, mk []byte) {
	h := func(b byte) []byte { m := hmac.New(sha256.New, ck); m.Write([]byte{b}); return m.Sum(nil) }
	return h(2), h(1)
}

// seal encrypts with XChaCha20-Poly1305 under a random nonce, prepended to the ciphertext. Each
// message key should encrypt one message only; the random nonce keeps confidentiality and
// integrity even when one is reused anyway, e.g. after restoring an old backup of the state.
func seal(mk, plaintext, ad []byte) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	rand.Read(nonce)
	a, _ := chacha20poly1305.NewX(mk) // keys are always 32 bytes
	return a.Seal(nonce, nonce, plaintext, ad)
}

func open(mk, ciphertext, ad []byte) ([]byte, error) {
	if len(ciphertext) < chacha20poly1305.NonceSizeX {
		return nil, errors.New("ratchet: message too short")
	}
	a, _ := chacha20poly1305.NewX(mk)
	return a.Open(nil, ciphertext[:chacha20poly1305.NonceSizeX], ciphertext[chacha20poly1305.NonceSizeX:], ad)
}
