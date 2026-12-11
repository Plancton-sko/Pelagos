package client

import (
	"flag"
	"os"
	"path/filepath"
)

// Flags registers the options shared by the command-line and desktop clients on fs, with
// defaults from the environment, and returns the Config they fill in. Secrets come only from the
// environment: PALAGOS_PASSPHRASE and PALAGOS_RELAY_KEY.
func Flags(fs *flag.FlagSet) *Config {
	home, _ := os.UserHomeDir()
	cfg := &Config{Passphrase: os.Getenv("PALAGOS_PASSPHRASE"), RelayKey: os.Getenv("PALAGOS_RELAY_KEY")}
	fs.StringVar(&cfg.State, "state", filepath.Join(home, ".palagos", "default.json"), "state file; use one per profile")
	fs.StringVar(&cfg.Relay, "relay", os.Getenv("PALAGOS_RELAY"), "relay address (host:port); empty for the relay saved in the profile, or direct mode")
	fs.StringVar(&cfg.Socks, "socks", "127.0.0.1:9050", "Tor SOCKS5 proxy; empty connects without Tor, to local IP addresses only")
	fs.StringVar(&cfg.Listen, "listen", "127.0.0.1:0", "direct mode: local address for incoming peers")
	fs.StringVar(&cfg.Control, "tor-control", "127.0.0.1:9051", "direct mode: Tor control port; empty to not publish an onion service")
	fs.StringVar(&cfg.ControlPassword, "tor-password", "", "Tor control port password, if Tor requires one")
	return cfg
}
