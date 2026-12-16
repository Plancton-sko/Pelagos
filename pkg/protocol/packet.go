// Package protocol defines the Palagos wire format and the authenticated handshake that starts a
// Double Ratchet session. See docs/protocol.md.
package protocol

import (
	"encoding/binary"
	"fmt"

	"palagos/pkg/crypto"
	"palagos/pkg/identity"
)

// Version is the wire format version, the first byte of every packet.
const Version = 3

// Packet types.
const (
	TypeInit byte = 1 // handshake start: ephemeral key signed by the sender's identity
	TypeResp byte = 2 // handshake answer: ephemeral key signed together with the Init's key
	TypeData byte = 3 // ratchet header + ciphertext
	// TypeAllow, sent to the relay with To == From, lists the fingerprints (32 bytes each) that
	// may queue packets for the sender: its contacts.
	TypeAllow byte = 4
)

// MaxMessage bounds a message's plaintext, and MaxPacket the data packet that carries it.
const (
	MaxMessage = 32 << 10
	MaxPacket  = PrefixSize + crypto.Overhead + MaxMessage
)

// PrefixSize is the clear-text prefix of every packet: version, type, epoch, sender, recipient.
// It is signed (handshake) or authenticated as AEAD associated data (data).
const PrefixSize = 1 + 1 + 8 + 32 + 32

// Packet is a parsed frame. Epoch identifies the session: when its handshake started, in Unix
// nanoseconds, with the lowest bit telling which side started it (see Initiate).
type Packet struct {
	Type     byte
	Epoch    uint64
	From, To identity.Fingerprint
	Body     []byte
}

// Prefix encodes the packet's clear-text prefix.
func (p *Packet) Prefix() []byte {
	b := append([]byte{Version, p.Type}, binary.BigEndian.AppendUint64(nil, p.Epoch)...)
	return append(append(b, p.From[:]...), p.To[:]...)
}

// Marshal encodes the packet.
func (p *Packet) Marshal() []byte { return append(p.Prefix(), p.Body...) }

// Parse decodes a packet.
func Parse(b []byte) (*Packet, error) {
	if len(b) < PrefixSize || b[0] != Version {
		return nil, fmt.Errorf("protocol: malformed packet")
	}
	return &Packet{
		Type:  b[1],
		Epoch: binary.BigEndian.Uint64(b[2:10]),
		From:  identity.Fingerprint(b[10:42]),
		To:    identity.Fingerprint(b[42:74]),
		Body:  b[PrefixSize:],
	}, nil
}
