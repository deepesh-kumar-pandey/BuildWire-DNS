package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/allocator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/registry"
)

const (
	DefaultListenAddress  = "127.0.0.1:5353"
	DefaultDomain         = "wiredns"
	DefaultTTL            = 60
	DefaultRequestTimeout = "3s"
	DefaultMaxConcurrent  = 1024
	DefaultSubnet         = "10.10.0.0/24"
	DefaultWireGuardIface = "wg0"
	DefaultStateFile      = "./data/machines.json"
	DefaultLogLevel       = "info"
	DefaultTUIRefresh     = "2s"
	DefaultTUIEventLimit  = 100
	minTUIRefreshInterval = 100 * time.Millisecond
	maxConfigFileSize     = 1 << 20 // 1 MiB
)

// Config holds all BuildWire-DNS runtime configuration.
type Config struct {
	Server      ServerConfig      `yaml:"server"`
	Network     NetworkConfig     `yaml:"network"`
	WireGuard   WireGuardConfig   `yaml:"wireguard"`
	Persistence PersistenceConfig `yaml:"persistence"`
	Logging     LoggingConfig     `yaml:"logging"`
	TUI         TUIConfig         `yaml:"tui"`
}

type ServerConfig struct {
	ListenAddress  string `yaml:"listen_address"`
	Domain         string `yaml:"domain"`
	TTL            uint32 `yaml:"ttl"`
	RequestTimeout string `yaml:"request_timeout"`
	MaxConcurrent  int    `yaml:"max_concurrent"`
}

type NetworkConfig struct {
	Subnet string `yaml:"subnet"`
}

type WireGuardConfig struct {
	Enabled   bool   `yaml:"enabled"`
	Interface string `yaml:"interface"`
}

type PersistenceConfig struct {
	Enabled   bool   `yaml:"enabled"`
	StateFile string `yaml:"state_file"`
}

type LoggingConfig struct {
	Level string `yaml:"level"`
}

type TUIConfig struct {
	RefreshInterval   string `yaml:"refresh_interval"`
	EventHistoryLimit int    `yaml:"event_history_limit"`
}

// DefaultConfig returns a Config populated with safe development defaults.
func DefaultConfig() Config {
	return Config{
		Server: ServerConfig{
			ListenAddress:  DefaultListenAddress,
			Domain:         DefaultDomain,
			TTL:            DefaultTTL,
			RequestTimeout: DefaultRequestTimeout,
			MaxConcurrent:  DefaultMaxConcurrent,
		},
		Network: NetworkConfig{
			Subnet: DefaultSubnet,
		},
		WireGuard: WireGuardConfig{
			Enabled:   false,
			Interface: DefaultWireGuardIface,
		},
		Persistence: PersistenceConfig{
			Enabled:   true,
			StateFile: DefaultStateFile,
		},
		Logging: LoggingConfig{
			Level: DefaultLogLevel,
		},
		TUI: TUIConfig{
			RefreshInterval:   DefaultTUIRefresh,
			EventHistoryLimit: DefaultTUIEventLimit,
		},
	}
}

// Load reads, parses, and validates a YAML configuration file.
func Load(path string) (Config, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return Config{}, errors.New("config path must not be empty")
	}

	f, err := os.Open(cleanPath) // #nosec G304 -- user-provided configuration file path
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", cleanPath, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileSize+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", cleanPath, err)
	}
	if int64(len(data)) > maxConfigFileSize {
		return Config{}, fmt.Errorf("config %q exceeds maximum size of %d bytes", cleanPath, maxConfigFileSize)
	}

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", cleanPath, err)
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("invalid config %q: %w", cleanPath, err)
	}
	return cfg, nil
}

// RefreshDuration returns the parsed TUI refresh interval.
func (c Config) RefreshDuration() (time.Duration, error) {
	return time.ParseDuration(strings.TrimSpace(c.TUI.RefreshInterval))
}

// RequestTimeoutDuration returns the parsed DNS server request timeout.
func (c Config) RequestTimeoutDuration() (time.Duration, error) {
	return time.ParseDuration(strings.TrimSpace(c.Server.RequestTimeout))
}

// Validate checks every configuration field and rejects invalid values.
func (c Config) Validate() error {
	if err := validateListenAddress(c.Server.ListenAddress); err != nil {
		return err
	}
	if _, err := registry.NormalizeHostname(c.Server.Domain); err != nil {
		return fmt.Errorf("server.domain: %w", err)
	}
	if c.Server.TTL <= 0 {
		return fmt.Errorf("server.ttl must be > 0, got %d", c.Server.TTL)
	}
	reqTimeout, err := c.RequestTimeoutDuration()
	if err != nil || reqTimeout <= 0 {
		return fmt.Errorf("server.request_timeout must be a positive duration, got %q", c.Server.RequestTimeout)
	}
	if c.Server.MaxConcurrent < 1 {
		return fmt.Errorf("server.max_concurrent must be >= 1, got %d", c.Server.MaxConcurrent)
	}
	if _, err := allocator.NewAllocatorWithPrefix(c.Network.Subnet); err != nil {
		return fmt.Errorf("network.subnet: %w", err)
	}
	if c.WireGuard.Enabled {
		if err := validateInterfaceName(c.WireGuard.Interface); err != nil {
			return fmt.Errorf("wireguard.interface: %w", err)
		}
	}
	if c.Persistence.Enabled {
		if err := validateStateFilePath(c.Persistence.StateFile); err != nil {
			return err
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.Logging.Level)) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level must be one of debug, info, warn, error; got %q", c.Logging.Level)
	}
	d, err := c.RefreshDuration()
	if err != nil {
		return fmt.Errorf("tui.refresh_interval: %w", err)
	}
	if d < minTUIRefreshInterval {
		return fmt.Errorf("tui.refresh_interval must be >= %s, got %s", minTUIRefreshInterval, d)
	}
	if c.TUI.EventHistoryLimit < 1 {
		return fmt.Errorf("tui.event_history_limit must be >= 1, got %d", c.TUI.EventHistoryLimit)
	}
	return nil
}

func validateListenAddress(addr string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("server.listen_address %q: %w", addr, err)
	}
	if host != "" {
		if ip := net.ParseIP(host); ip == nil && host != "localhost" {
			if _, err := registry.NormalizeHostname(host); err != nil {
				return fmt.Errorf("server.listen_address invalid host %q", host)
			}
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("server.listen_address invalid port %q", portStr)
	}
	return nil
}

func validateInterfaceName(name string) error {
	if len(name) == 0 || len(name) > 15 {
		return fmt.Errorf("interface name %q must be 1..15 characters", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("interface name %q contains invalid character %q", name, c)
		}
	}
	return nil
}

func validateStateFilePath(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("persistence.state_file must not be empty when persistence is enabled")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return errors.New("persistence.state_file contains NUL byte")
	}
	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == ".." {
			return fmt.Errorf("persistence.state_file %q must not contain '..' traversal segments", raw)
		}
	}
	return nil
}
