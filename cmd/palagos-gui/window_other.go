//go:build !linux

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
)

// window opens uri in the default browser and waits for Ctrl+C. A native window on Windows
// (WebView2) and macOS (WKWebView) is future work.
func window(uri string) {
	open := map[string][]string{"darwin": {"open"}, "windows": {"rundll32", "url.dll,FileProtocolHandler"}}[runtime.GOOS]
	if open == nil {
		open = []string{"xdg-open"}
	}
	if err := exec.Command(open[0], append(open[1:], uri)...).Start(); err != nil {
		log.Print(err)
	}
	fmt.Println("Palagos is open in your browser at", uri)
	fmt.Println("Press Ctrl+C to quit.")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
}
