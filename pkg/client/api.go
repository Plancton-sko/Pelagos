package client

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"net/http"

	"palagos/pkg/identity"
)

//go:embed ui.html
var ui []byte

// Handler serves the web UI at / and the JSON API at /api/, the one interface for browsers and
// native apps. Every API request must carry "Authorization: Bearer <token>": that stops other
// local users, other programs and web pages (cross-site requests, DNS rebinding) from using it.
//
//	GET  /api/me                          {"code", "fingerprint"}
//	GET  /api/contacts                    [ContactInfo]
//	POST /api/contacts                    {"name", "code"} -> ContactInfo
//	GET  /api/contacts/{fp}/messages      [Message]
//	POST /api/contacts/{fp}/messages      {"text"}
func (n *Node) Handler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		w.Write(ui)
	})
	api := func(pattern string, h func(r *http.Request, fp identity.Fingerprint) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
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
		return map[string]string{"code": n.Code(), "fingerprint": n.me.String()}, nil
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
