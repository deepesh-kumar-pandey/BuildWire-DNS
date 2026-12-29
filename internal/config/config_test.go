package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultConfigValid(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig() should be valid, got: %v", err)
	}
}

func TestLoadConfigFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wiredns.yaml")
	content := `
server:
  listen_address: "127.0.0.1:5354"
  domain: "lab.wiredns"
  ttl: 30
network:
  subnet: "10.20.0.0/24"
wireguard:
  enabled: true
  interface: "wg0"
persistence:
  enabled: true
  state_file: "./data/state.json"
logging:
  level: "debug"
tui:
  refresh_interval: "1s"
  event_history_limit: 50
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if cfg.Server.ListenAddress != "127.0.0.1:5354" || cfg.Server.Domain != "lab.wiredns" || cfg.Server.TTL != 30 {
		t.Fatalf("unexpected server config: %+v", cfg.Server)
	}
	if cfg.Network.Subnet != "10.20.0.0/24" {
		t.Fatalf("unexpected subnet: %s", cfg.Network.Subnet)
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load("/nonexistent/wiredns.yaml"); err == nil {
		t.Fatal("expected error for missing config file")
	}
}

func TestConfigValidationRejectsInvalidValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"bad listen address", func(c *Config) { c.Server.ListenAddress = "not-a-host-port" }},
		{"bad port", func(c *Config) { c.Server.ListenAddress = "127.0.0.1:99999" }},
		{"bad domain", func(c *Config) { c.Server.Domain = "bad..domain" }},
		{"zero ttl", func(c *Config) { c.Server.TTL = 0 }},
		{"bad subnet", func(c *Config) { c.Network.Subnet = "10.10.0.1/32" }},
		{"bad wg iface", func(c *Config) { c.WireGuard.Enabled = true; c.WireGuard.Interface = "wg0;rm -rf" }},
		{"empty state file", func(c *Config) { c.Persistence.Enabled = true; c.Persistence.StateFile = "" }},
		{"bad log level", func(c *Config) { c.Logging.Level = "verbose" }},
		{"too fast tui refresh", func(c *Config) { c.TUI.RefreshInterval = "10ms" }},
		{"zero event limit", func(c *Config) { c.TUI.EventHistoryLimit = 0 }},
		{"state file traversal", func(c *Config) { c.Persistence.StateFile = "../../etc/passwd" }},
		{"bad request timeout", func(c *Config) { c.Server.RequestTimeout = "0s" }},
		{"zero max concurrent", func(c *Config) { c.Server.MaxConcurrent = 0 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func FuzzConfigParse(f *testing.F) {
	f.Add("server:\n  listen_address: 127.0.0.1:5353\n  domain: wiredns\n  ttl: 60\n")
	f.Add("network:\n  subnet: 10.10.0.0/32\n")
	f.Add(":::invalid_yaml:::")

	f.Fuzz(func(t *testing.T, content string) {
		dir := t.TempDir()
		p := filepath.Join(dir, "fuzz.yaml")
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		_, _ = Load(p)
	})
}
