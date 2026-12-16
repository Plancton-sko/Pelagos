// Package tests runs whole clients against a real relay or each other over TCP.
package tests

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"palagos/pkg/client"
	"palagos/pkg/relay"
)

func startRelay(t *testing.T) string {
	r, _ := relay.New("")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go r.Serve(l)
	return l.Addr().String()
}

// open loads (or creates) the named profile in dir.
func open(t *testing.T, dir, name, relayAddr string) *client.Node {
	n, err := client.Open(client.Config{State: filepath.Join(dir, name+".json"), Relay: relayAddr, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

// run starts n and returns a function that stops it and releases its profile.
func run(n *client.Node) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { n.Run(ctx); close(done) }()
	return func() { cancel(); <-done; n.Close() }
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// conversation returns n's messages with the contact called name, as "<who>:<text>" strings.
func conversation(n *client.Node, name string) string {
	fp, _ := n.Find(name)
	msgs, _ := n.Messages(fp)
	var out []string
	for _, m := range msgs {
		who := "in"
		if m.Out {
			who = "out"
			if !m.Sent {
				who = "unsent"
			}
		}
		out = append(out, who+":"+m.Text)
	}
	return strings.Join(out, " ")
}

func introduce(t *testing.T, a, b *client.Node) {
	if _, err := a.AddContact("bob", b.Code()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.AddContact("alice", a.Code()); err != nil {
		t.Fatal(err)
	}
}

func send(t *testing.T, n *client.Node, to, text string) {
	fp, err := n.Find(to)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Send(fp, text); err != nil {
		t.Fatal(err)
	}
}

// Alice and Bob are never online at the same time, and both restart in between: the relay's
// mailbox and the persisted sessions carry the conversation.
func TestRelayNeverOnlineTogether(t *testing.T) {
	relayAddr, dir := startRelay(t), t.TempDir()
	alice, bob := open(t, dir, "alice", relayAddr), open(t, dir, "bob", relayAddr)
	introduce(t, alice, bob)
	bob.Close()

	send(t, alice, "bob", "oi bob")
	stop := run(alice) // sends the handshake; the message waits for the session
	time.Sleep(300 * time.Millisecond)
	stop()

	bob = open(t, dir, "bob", relayAddr)
	stop = run(bob) // answers the handshake, and can talk right away
	send(t, bob, "alice", "oi alice")
	eventually(t, "bob's message to be sent", func() bool { return conversation(bob, "alice") == "out:oi alice" })
	stop()

	alice = open(t, dir, "alice", relayAddr)
	stop = run(alice)
	eventually(t, "alice to get the session and bob's message", func() bool {
		return conversation(alice, "bob") == "out:oi bob in:oi alice"
	})
	stop()

	bob = open(t, dir, "bob", relayAddr)
	stop = run(bob)
	defer stop()
	eventually(t, "bob to get alice's message", func() bool {
		return conversation(bob, "alice") == "out:oi alice in:oi bob"
	})
}

// Bob installs the app and connects before adding Alice, whose first message is already waiting:
// her handshake must wait at the relay until he adds her, not be lost.
func TestFirstContactBeforeAdding(t *testing.T) {
	relayAddr, dir := startRelay(t), t.TempDir()
	alice, bob := open(t, dir, "alice", relayAddr), open(t, dir, "bob", relayAddr)
	if _, err := alice.AddContact("bob", bob.Code()); err != nil {
		t.Fatal(err)
	}
	send(t, alice, "bob", "oi bob")
	defer run(alice)()
	time.Sleep(300 * time.Millisecond)
	defer run(bob)()
	time.Sleep(300 * time.Millisecond) // Bob logs in and registers no contacts
	if _, err := bob.AddContact("alice", alice.Code()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "bob to get alice's first message", func() bool { return conversation(bob, "alice") == "in:oi bob" })
	eventually(t, "alice's message to be marked sent", func() bool { return conversation(alice, "bob") == "out:oi bob" })
}

// Both send their first message at the same moment, so both start a handshake.
func TestSimultaneousHandshakes(t *testing.T) {
	relayAddr, dir := startRelay(t), t.TempDir()
	alice, bob := open(t, dir, "alice", relayAddr), open(t, dir, "bob", relayAddr)
	introduce(t, alice, bob)
	send(t, alice, "bob", "a")
	send(t, bob, "alice", "b")
	defer run(alice)()
	defer run(bob)()
	eventually(t, "both messages", func() bool {
		return strings.Contains(conversation(alice, "bob"), "in:b") && strings.Contains(conversation(bob, "alice"), "in:a")
	})
	for range 3 { // and the session keeps working
		send(t, alice, "bob", "again")
		send(t, bob, "alice", "again")
	}
	eventually(t, "follow-ups", func() bool {
		return strings.Count(conversation(alice, "bob"), "in:again") == 3 && strings.Count(conversation(bob, "alice"), "in:again") == 3
	})
}

// Direct mode: no relay, each client listens and dials the other (here without Tor).
func TestDirect(t *testing.T) {
	dir := t.TempDir()
	alice, bob := open(t, dir, "alice", ""), open(t, dir, "bob", "")
	defer run(alice)()
	defer run(bob)()
	eventually(t, "addresses", func() bool { return strings.Contains(alice.Code(), "@") && strings.Contains(bob.Code(), "@") })
	introduce(t, alice, bob)
	send(t, alice, "bob", "direto")
	eventually(t, "delivery", func() bool { return conversation(bob, "alice") == "in:direto" })
	send(t, bob, "alice", "recebido")
	eventually(t, "reply", func() bool { return conversation(alice, "bob") == "out:direto in:recebido" })
}

func TestEncryptedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	n, err := client.Open(client.Config{State: path, Passphrase: "correct horse"})
	if err != nil {
		t.Fatal(err)
	}
	n.Close()
	for _, pass := range []string{"", "wrong"} {
		if _, err := client.Open(client.Config{State: path, Passphrase: pass}); err == nil {
			t.Fatalf("opened encrypted state with passphrase %q", pass)
		}
	}
	again, err := client.Open(client.Config{State: path, Passphrase: "correct horse"})
	if err != nil || again.Fingerprint() != n.Fingerprint() {
		t.Fatalf("reopen: %v", err)
	}
}

func TestAPIRequiresToken(t *testing.T) {
	n := open(t, t.TempDir(), "me", "")
	srv := httptest.NewServer(n.Handler("secret"))
	defer srv.Close()
	for token, want := range map[string]int{"": 401, "wrong": 401, "secret": 200} {
		req, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("token %q: status %d, want %d", token, res.StatusCode, want)
		}
	}
}

// The HTTP API alone is enough to run a conversation, as a native app would.
func TestAPIConversation(t *testing.T) {
	relayAddr, dir := startRelay(t), t.TempDir()
	alice, bob := open(t, dir, "alice", relayAddr), open(t, dir, "bob", relayAddr)
	defer run(alice)()
	defer run(bob)()
	apiA, apiB := httptest.NewServer(alice.Handler("ta")), httptest.NewServer(bob.Handler("tb"))
	defer apiA.Close()
	defer apiB.Close()

	call := func(srv *httptest.Server, token, method, path, body string, out any) int {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if out != nil && res.StatusCode == 200 {
			json.NewDecoder(res.Body).Decode(out)
		}
		return res.StatusCode
	}
	var meA, meB struct{ Code, Fingerprint string }
	call(apiA, "ta", "GET", "/api/me", "", &meA)
	call(apiB, "tb", "GET", "/api/me", "", &meB)
	var bobContact client.ContactInfo
	if s := call(apiA, "ta", "POST", "/api/contacts", `{"name":"Bob","code":"`+meB.Code+`"}`, &bobContact); s != 200 {
		t.Fatalf("add contact: %d", s)
	}
	call(apiB, "tb", "POST", "/api/contacts", `{"name":"Alice","code":"`+meA.Code+`"}`, nil)
	var empty json.RawMessage
	if call(apiB, "tb", "GET", "/api/contacts/"+meA.Fingerprint+"/messages", "", &empty); string(empty) != "[]" {
		t.Fatalf("a conversation without messages is %q, want []", empty)
	}
	if s := call(apiA, "ta", "POST", "/api/contacts/"+meB.Fingerprint+"/messages", `{"text":"via API"}`, nil); s != 200 {
		t.Fatalf("send: %d", s)
	}
	eventually(t, "delivery through the API", func() bool {
		var msgs []client.Message
		call(apiB, "tb", "GET", "/api/contacts/"+meA.Fingerprint+"/messages", "", &msgs)
		return len(msgs) == 1 && msgs[0].Text == "via API" && !msgs[0].Out
	})
	eventually(t, "the sender to see it sent and the session secure", func() bool {
		var contacts []client.ContactInfo
		call(apiA, "ta", "GET", "/api/contacts", "", &contacts)
		return len(contacts) == 1 && contacts[0].Secure && contacts[0].Last != nil && contacts[0].Last.Sent
	})
	if bobContact.SafetyNumber == "" || bobContact.Name != "Bob" {
		t.Fatalf("contact: %+v", bobContact)
	}

	for _, bad := range []struct{ method, path, body string }{
		{"POST", "/api/contacts", `{"name":"x","code":"zz"}`},                     // bad code
		{"POST", "/api/contacts", `not json`},                                     // bad body
		{"GET", "/api/contacts/abc/messages", ""},                                 // bad fingerprint
		{"GET", "/api/contacts/" + strings.Repeat("0", 64) + "/messages", ""},     // unknown contact
		{"POST", "/api/contacts/" + meB.Fingerprint + "/messages", `{"text":""}`}, // empty message
	} {
		if s := call(apiA, "ta", bad.method, bad.path, bad.body, nil); s != 400 {
			t.Errorf("%s %s %s: status %d, want 400", bad.method, bad.path, bad.body, s)
		}
	}
}

// A private relay refuses clients without its key; the relay chosen in the app is saved.
func TestRelayKeyAndSettings(t *testing.T) {
	r, _ := relay.New("")
	r.Key = []byte("secret")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go r.Serve(l)

	dir := t.TempDir()
	n := open(t, dir, "me", "")
	stop := run(n)
	eventually(t, "direct mode to listen", func() bool { return n.Status() == client.Status{Mode: "direct", Online: true} })
	if err := n.SetRelay("no port", ""); err == nil {
		t.Fatal("bad relay address accepted")
	}
	n.SetRelay(l.Addr().String(), "wrong")
	eventually(t, "a wrong key to be reported", func() bool { return strings.Contains(n.Status().Error, "relay key") })
	n.SetRelay(l.Addr().String(), "secret")
	eventually(t, "login", func() bool { s := n.Status(); return s.Online && s.Error == "" && s.Mode == "relay" })
	stop()

	if s := open(t, dir, "me", "").Status(); s.Relay != l.Addr().String() {
		t.Fatalf("relay not saved: %+v", s)
	}
}

// An encrypted profile without its passphrase is unlocked from the UI.
func TestLockedProfileUnlocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	n, err := client.Open(client.Config{State: path, Passphrase: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	n.Close()
	if _, err := client.Open(client.Config{State: path}); !errors.Is(err, client.ErrPassphrase) {
		t.Fatalf("opening without the passphrase: %v", err)
	}
	srv := httptest.NewServer(client.Locked("tok", func(pass string) (http.Handler, error) {
		n, err := client.Open(client.Config{State: path, Passphrase: pass})
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { n.Close() })
		return n.Handler("tok"), nil
	}))
	defer srv.Close()
	for _, step := range []struct {
		method, path, token, body string
		want                      int
	}{
		{"GET", "/", "", "", 200},
		{"GET", "/api/me", "tok", "", 423},
		{"POST", "/api/unlock", "", `{"passphrase":"pw"}`, 401},
		{"POST", "/api/unlock", "tok", `{"passphrase":"wrong"}`, 403},
		{"POST", "/api/unlock", "tok", `{"passphrase":"pw"}`, 200},
		{"GET", "/api/me", "tok", "", 200},
	} {
		req, _ := http.NewRequest(step.method, srv.URL+step.path, strings.NewReader(step.body))
		req.Header.Set("Authorization", "Bearer "+step.token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != step.want {
			t.Fatalf("%s %s: %d, want %d", step.method, step.path, res.StatusCode, step.want)
		}
	}
}
