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
	"unsafe"

	"palagos/pkg/client"
)

var stop context.CancelFunc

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
	n, err := client.Open(cfg)
	if err != nil {
		return
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	if stop != nil {
		stop()
	}
	var ctx context.Context
	ctx, stop = context.WithCancel(context.Background())
	token = rand.Text()
	srv := &http.Server{Handler: n.Handler(token)}
	context.AfterFunc(ctx, func() { srv.Close() })
	go srv.Serve(l)
	go n.Run(ctx)
	return "http://" + l.Addr().String(), token, nil
}

// Palagos_Stop stops the node started by Palagos_Start.
//
//export Palagos_Stop
func Palagos_Stop() {
	if stop != nil {
		stop()
		stop = nil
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
