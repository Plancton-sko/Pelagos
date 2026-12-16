package protocol

import (
	"bytes"
	"crypto/ed25519"
	"errors"

	"palagos/pkg/crypto"
	"palagos/pkg/identity"
)

// Session is an established Double Ratchet session with one peer. Resp is kept by the responder
// so that a retransmitted Init gets the same answer instead of a second, conflicting session.
type Session struct {
	Epoch   uint64
	Ratchet *crypto.Ratchet
	Resp    []byte `json:",omitempty"`
}

// Pending is a handshake we started and whose Resp has not arrived yet.
type Pending struct {
	Epoch uint64
	Key   []byte // our ephemeral X25519 private key
	Init  []byte // the Init packet, kept for retransmission
}

// Initiate starts a handshake from me to peer. The lowest bit of the epoch is set to the
// direction, so handshakes both sides start at the same instant still get distinct epochs.
func Initiate(me ed25519.PrivateKey, peer ed25519.PublicKey, epoch uint64) *Pending {
	priv, pub := crypto.NewKeyPair()
	p := &Packet{From: identity.Of(me.Public().(ed25519.PublicKey)), To: identity.Of(peer), Type: TypeInit}
	if p.Epoch = epoch &^ 1; bytes.Compare(p.From[:], p.To[:]) > 0 {
		p.Epoch |= 1
	}
	p.Body = append(pub, ed25519.Sign(me, append(p.Prefix(), pub...))...)
	return &Pending{Epoch: p.Epoch, Key: priv, Init: p.Marshal()}
}

// Accept answers a verified Init from peer, returning the new responder session (its Resp field
// holds the packet to send back).
func Accept(me ed25519.PrivateKey, peer ed25519.PublicKey, init *Packet) (*Session, error) {
	theirs, err := verify(peer, init, TypeInit, nil)
	if err != nil {
		return nil, err
	}
	priv, pub := crypto.NewKeyPair()
	r, err := crypto.New(priv, theirs, false)
	if err != nil {
		return nil, err
	}
	p := &Packet{Type: TypeResp, Epoch: init.Epoch, From: init.To, To: init.From}
	p.Body = append(pub, ed25519.Sign(me, append(append(p.Prefix(), pub...), theirs...))...)
	return &Session{Epoch: init.Epoch, Ratchet: r, Resp: p.Marshal()}, nil
}

// Complete finishes a handshake we started, given peer's verified Resp.
func (h *Pending) Complete(peer ed25519.PublicKey, resp *Packet) (*Session, error) {
	init, _ := Parse(h.Init)
	if resp.Epoch != h.Epoch || resp.From != init.To || resp.To != init.From {
		return nil, errors.New("protocol: response does not match our handshake")
	}
	theirs, err := verify(peer, resp, TypeResp, init.Body[:32])
	if err != nil {
		return nil, err
	}
	r, err := crypto.New(h.Key, theirs, true)
	if err != nil {
		return nil, err
	}
	return &Session{Epoch: h.Epoch, Ratchet: r}, nil
}

// CheckInit verifies that an Init is well formed and signed by its sender, whose public key is
// peer. The relay uses it before holding a handshake from someone the recipient has not listed.
func CheckInit(peer ed25519.PublicKey, p *Packet) error {
	_, err := verify(peer, p, TypeInit, nil)
	return err
}

// verify checks a handshake packet's signature and returns the ephemeral key it carries. The
// signature covers the prefix (type, epoch, both fingerprints), the key and, for Resp, the Init's
// key, so it cannot be replayed to another peer, session or handshake.
func verify(peer ed25519.PublicKey, p *Packet, typ byte, initKey []byte) ([]byte, error) {
	if p.Type != typ || len(p.Body) != 32+ed25519.SignatureSize || p.From != identity.Of(peer) {
		return nil, errors.New("protocol: malformed handshake")
	}
	key := p.Body[:32]
	if !ed25519.Verify(peer, bytes.Join([][]byte{p.Prefix(), key, initKey}, nil), p.Body[32:]) {
		return nil, errors.New("protocol: bad handshake signature")
	}
	return bytes.Clone(key), nil
}

// Seal encrypts a message from one peer to another.
func (s *Session) Seal(from, to identity.Fingerprint, plaintext []byte) []byte {
	p := &Packet{Type: TypeData, Epoch: s.Epoch, From: from, To: to}
	header, ct := s.Ratchet.Encrypt(plaintext, p.Prefix())
	p.Body = append(header, ct...)
	return p.Marshal()
}

// Open decrypts a data packet of this session.
func (s *Session) Open(p *Packet) ([]byte, error) {
	if p.Type != TypeData || p.Epoch != s.Epoch || len(p.Body) < crypto.HeaderSize {
		return nil, errors.New("protocol: packet is not a message of this session")
	}
	return s.Ratchet.Decrypt(p.Body[:crypto.HeaderSize], p.Body[crypto.HeaderSize:], p.Prefix())
}
