// Command bridge builds Palagos as a C library for native apps (Flutter/Dart FFI, Swift, Kotlin,
// C++):
//
//	go build -buildmode=c-shared -o libpalagos.so ./pkg/bridge
//
// The library runs the engine in-process and serves the same HTTP API as `palagos serve` on a
// random loopback port; the app talks to it with any HTTP client.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"
	"unsafe"

	"palagos/pkg/client"
)

var (
	mu      sync.Mutex
	running func() // stops the running node and waits until it has released its profile
)

// Palagos_Start opens the node described by configJSON (the fields of client.Config, e.g.
// {"State": "/data/palagos.json", "Relay": "xxx.onion:9090", "Socks": "127.0.0.1:9050"}) and
// returns {"url": ..., "token": ...} or {"error": ...}. Free the result with Palagos_Free.
//
//export Palagos_Start
func Palagos_Start(configJSON *C.char) *C.char {
	url, token, err := start(C.GoString(configJSON))
	if err != nil {
		return result(map[string]string{"error": err.Error()})
	}
	return result(map[string]string{"url": url, "token": token})
}

func start(configJSON string) (url, token string, err error) {
	var cfg client.Config
	if err = json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
	n, err := client.Open(cfg)
	if err != nil {
		return
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		n.Close()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	token = rand.Text()
	srv := &http.Server{Handler: n.Handler(token), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(l)
	go func() {
		n.Run(ctx)
		srv.Close()
		n.Close()
		close(done)
	}()
	running = func() { cancel(); <-done }
	return "http://" + l.Addr().String(), token, nil
}

// Palagos_Stop stops the node started by Palagos_Start.
//
//export Palagos_Stop
func Palagos_Stop() {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
}

func stopLocked() {
	if running != nil {
		running()
		running = nil
	}
}

// Palagos_Free releases a string returned by the library.
//
//export Palagos_Free
func Palagos_Free(s *C.char) { C.free(unsafe.Pointer(s)) }

func result(v any) *C.char {
	b, _ := json.Marshal(v)
	return C.CString(string(b))
}

func main() {}
