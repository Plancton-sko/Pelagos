package client

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"net/http"
	"sync"

	"palagos/pkg/identity"
)

//go:embed ui.html
var ui []byte

// Handler serves the web UI at / and the JSON API at /api/, the one interface for browsers and
// native apps. Every API request must carry "Authorization: Bearer <token>": that stops other
// local users, other programs and web pages (cross-site requests, DNS rebinding) from using it.
//
//	GET  /api/me                          {"code", "fingerprint", "status": Status}
//	POST /api/settings                    {"relay", "relay_key"}: relay "" = direct mode; relay_key
//	                                      null keeps the current key
//	GET  /api/contacts                    [ContactInfo]
//	POST /api/contacts                    {"name", "code"} -> ContactInfo
//	GET  /api/contacts/{fp}/messages      [Message]
//	POST /api/contacts/{fp}/messages      {"text"}
func (n *Node) Handler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", serveUI)
	api := func(pattern string, h func(r *http.Request, fp identity.Fingerprint) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !authorized(w, r, token) {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			var fp identity.Fingerprint
			v, err := any(nil), error(nil)
			if s := r.PathValue("fp"); s != "" {
				fp, err = identity.ParseFingerprint(s)
			}
			if err == nil {
				v, err = h(r, fp)
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(v)
		})
	}
	api("GET /api/me", func(*http.Request, identity.Fingerprint) (any, error) {
		return map[string]any{"code": n.Code(), "fingerprint": n.me.String(), "status": n.Status()}, nil
	})
	api("POST /api/settings", func(r *http.Request, _ identity.Fingerprint) (any, error) {
		var req struct {
			Relay    string
			RelayKey *string `json:"relay_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return nil, err
		}
		if req.RelayKey == nil {
			n.mu.Lock()
			key := n.cfg.RelayKey
			n.mu.Unlock()
			req.RelayKey = &key
		}
		return struct{}{}, n.SetRelay(req.Relay, *req.RelayKey)
	})
	api("GET /api/contacts", func(*http.Request, identity.Fingerprint) (any, error) {
		return n.Contacts(), nil
	})
	api("POST /api/contacts", func(r *http.Request, _ identity.Fingerprint) (any, error) {
		var req struct{ Name, Code string }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return nil, err
		}
		return n.AddContact(req.Name, req.Code)
	})
	api("GET /api/contacts/{fp}/messages", func(_ *http.Request, fp identity.Fingerprint) (any, error) {
		return n.Messages(fp)
	})
	api("POST /api/contacts/{fp}/messages", func(r *http.Request, fp identity.Fingerprint) (any, error) {
		var req struct{ Text string }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return nil, err
		}
		return struct{}{}, n.Send(fp, req.Text)
	})
	return mux
}

func serveUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	w.Write(ui)
}

// authorized checks the bearer token, and keeps API responses, which hold messages, out of any
// disk cache.
func authorized(w http.ResponseWriter, r *http.Request, token string) bool {
	w.Header().Set("Cache-Control", "no-store")
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

// Locked serves the web UI for a profile whose state file is encrypted, before it is opened. The
// API answers 423 Locked, except POST /api/unlock {"passphrase"}, which calls open; once open
// succeeds, the handler it returns serves every request.
func Locked(token string, open func(passphrase string) (http.Handler, error)) http.Handler {
	var (
		mu   sync.Mutex // also makes passphrase attempts one at a time
		next http.Handler
	)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		h := next
		mu.Unlock()
		switch {
		case h != nil:
			h.ServeHTTP(w, r)
		case r.Method == "GET" && r.URL.Path == "/":
			serveUI(w, r)
		case !authorized(w, r, token):
		case r.Method != "POST" || r.URL.Path != "/api/unlock":
			http.Error(w, "profile is locked", http.StatusLocked)
		default:
			var req struct{ Passphrase string }
			json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req)
			mu.Lock()
			defer mu.Unlock()
			if next == nil {
				h, err := open(req.Passphrase)
				if err != nil {
					http.Error(w, err.Error(), http.StatusForbidden)
					return
				}
				next = h
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("{}"))
		}
	})
}
