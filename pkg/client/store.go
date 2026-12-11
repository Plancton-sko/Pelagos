package client

import (
	"bytes"
	"cmp"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"palagos/internal/fsutil"
	"palagos/pkg/identity"
	"palagos/pkg/protocol"
)

// state is everything a node persists: identity, contacts, sessions and history.
type state struct {
	Seed     []byte // Ed25519 identity seed
	Address  string // our direct-mode address, once published
	OnionKey string // key of our onion service, so its address is stable
	Relay    string // relay chosen in the app, used when none is configured
	RelayKey string
	Contacts map[identity.Fingerprint]*contact
}

type contact struct {
	Name     string
	Key      ed25519.PublicKey
	Address  string              // the contact's direct-mode address
	Sessions []*protocol.Session // newest last; data packets name theirs by epoch
	Pending  *protocol.Pending   // handshake we started, waiting for its Resp
	Queue    [][]byte            // handshake packets waiting to be accepted
	Sealed   map[int][]byte      // encrypted packets of unsent messages, by message index
	Messages []Message
}

// maxSessions bounds the sessions kept per contact. More than one exists when both sides started
// a handshake at the same time, or the peer restarted one; packets of any of them still decrypt.
const maxSessions = 4

// session returns the session with the given epoch, if kept.
func (c *contact) session(epoch uint64) *protocol.Session {
	i := slices.IndexFunc(c.Sessions, func(s *protocol.Session) bool { return s.Epoch == epoch })
	if i < 0 {
		return nil
	}
	return c.Sessions[i]
}

// newest returns the session to send with: the one from the latest handshake.
func (c *contact) newest() *protocol.Session {
	if len(c.Sessions) == 0 {
		return nil
	}
	return c.Sessions[len(c.Sessions)-1]
}

func (c *contact) add(s *protocol.Session) {
	c.Sessions = append(c.Sessions, s)
	slices.SortFunc(c.Sessions, func(a, b *protocol.Session) int { return cmp.Compare(a.Epoch, b.Epoch) })
	c.Sessions = c.Sessions[max(0, len(c.Sessions)-maxSessions):]
}

// Message is one entry of a conversation.
type Message struct {
	Out  bool      `json:"out"` // written by us
	Text string    `json:"text"`
	At   time.Time `json:"at"`
	Sent bool      `json:"sent,omitempty"` // outgoing: handed to the relay or the peer
}

// vault reads and writes the state file, encrypted with XChaCha20-Poly1305 under an Argon2id key
// when a passphrase is set. The key is derived once per process; each save uses a fresh nonce.
type vault struct {
	path string
	salt []byte
	aead cipher.AEAD
}

const magic = "PALAGOS1"

// ErrPassphrase means the state file is encrypted and no passphrase, or a wrong one, was given.
var ErrPassphrase = errors.New("wrong or missing passphrase")

func openVault(path, passphrase string, st *state) (*vault, error) {
	v := &vault{path: path}
	data, err := os.ReadFile(path)
	switch {
	case os.IsNotExist(err):
		data, err = nil, nil
	case err == nil && len(data) == 0: // never written empty: refuse rather than replace the identity
		return nil, fmt.Errorf("state file %s is empty", path)
	}
	if err != nil {
		return nil, err
	}
	rest, encrypted := bytes.CutPrefix(data, []byte(magic))
	if passphrase != "" {
		v.salt = make([]byte, 16)
		if encrypted && len(rest) >= 16 {
			copy(v.salt, rest)
		} else {
			rand.Read(v.salt)
		}
		v.aead, _ = chacha20poly1305.NewX(argon2.IDKey([]byte(passphrase), v.salt, 3, 64<<10, 4, 32))
	}
	if encrypted {
		if v.aead == nil {
			return nil, fmt.Errorf("state file is encrypted: %w (set PALAGOS_PASSPHRASE)", ErrPassphrase)
		}
		if len(rest) < 16+chacha20poly1305.NonceSizeX {
			return nil, errors.New("state file is corrupted")
		}
		if data, err = v.aead.Open(nil, rest[16:40], rest[40:], nil); err != nil {
			return nil, fmt.Errorf("%w, or corrupted state file", ErrPassphrase)
		}
	}
	if len(data) > 0 {
		err = json.Unmarshal(data, st)
	}
	return v, err
}

func (v *vault) save(st *state) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if v.aead != nil {
		nonce := make([]byte, chacha20poly1305.NonceSizeX)
		rand.Read(nonce)
		data = slices.Concat([]byte(magic), v.salt, nonce, v.aead.Seal(nil, nonce, data, nil))
	}
	return fsutil.WriteFile(v.path, data)
}
