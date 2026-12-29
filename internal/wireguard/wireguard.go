package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	defaultCommandTimeout = 3 * time.Second
	maxOutputBytes        = 1 << 20 // 1 MiB
)

var (
	// ErrToolUnavailable is returned when the wg binary is not found on PATH.
	ErrToolUnavailable = errors.New("wg tool not available")
	// ErrInvalidInterface is returned when an interface name fails validation.
	ErrInvalidInterface = errors.New("invalid WireGuard interface name")
	// ErrOutputTooLarge is returned when wg command output exceeds maxOutputBytes.
	ErrOutputTooLarge = errors.New("wg command output exceeds maximum allowed size")
)

// Runner executes a command without invoking a shell.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// LookPathFunc checks whether a binary exists on PATH.
type LookPathFunc func(file string) (string, error)

// Peer describes a WireGuard peer parsed from `wg show <iface> dump`.
type Peer struct {
	PublicKey           string
	Endpoint            string
	AllowedIPs          []netip.Prefix
	LatestHandshakeUnix int64
	TransferRxBytes     int64
	TransferTxBytes     int64
	PersistentKeepalive string
}

// InterfaceStatus represents read-only inspection state for a WireGuard interface.
type InterfaceStatus struct {
	Available  bool
	Interface  string
	PublicKey  string
	ListenPort int
	Peers      []Peer
	CheckedAt  time.Time
	Error      string
}

// Inspector performs read-only WireGuard inspection using `wg`.
type Inspector struct {
	run      Runner
	lookPath LookPathFunc
}

// NewInspector creates an Inspector using standard os/exec.
func NewInspector() *Inspector {
	return &Inspector{
		run:      defaultRunner,
		lookPath: exec.LookPath,
	}
}

// NewInspectorWithRunner creates an Inspector with injected command and lookup functions for testing.
func NewInspectorWithRunner(run Runner, lookPath LookPathFunc) *Inspector {
	if run == nil {
		run = defaultRunner
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	return &Inspector{
		run:      run,
		lookPath: lookPath,
	}
}

func defaultRunner(ctx context.Context, _ string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "wg", args...) // #nosec G204 -- fixed binary "wg" with validated interface name argument
	return cmd.CombinedOutput()
}

// IsAvailable reports whether the `wg` CLI tool is present.
func (i *Inspector) IsAvailable() bool {
	_, err := i.lookPath("wg")
	return err == nil
}

// Inspect reads interface and peer state via `wg show <iface> dump`.
// It never modifies interfaces, peers, routes, or configuration files.
func (i *Inspector) Inspect(ctx context.Context, iface string) (InterfaceStatus, error) {
	status := InterfaceStatus{
		Interface: iface,
		CheckedAt: time.Now().UTC(),
	}

	if err := ValidateInterfaceName(iface); err != nil {
		status.Error = err.Error()
		return status, err
	}

	if !i.IsAvailable() {
		status.Error = ErrToolUnavailable.Error()
		return status, ErrToolUnavailable
	}
	status.Available = true

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultCommandTimeout)
		defer cancel()
	}

	out, err := i.run(ctx, "wg", "show", iface, "dump")
	if len(out) > maxOutputBytes {
		status.Error = ErrOutputTooLarge.Error()
		return status, ErrOutputTooLarge
	}
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			err = fmt.Errorf("wg show %s dump: %w (%s)", iface, err, msg)
		} else {
			err = fmt.Errorf("wg show %s dump: %w", iface, err)
		}
		status.Error = err.Error()
		return status, err
	}

	parsed, err := ParseDump(iface, string(out))
	if err != nil {
		status.Error = err.Error()
		return status, err
	}
	parsed.Available = true
	parsed.CheckedAt = status.CheckedAt
	return parsed, nil
}

// ValidateInterfaceName ensures an interface name is safe and within Linux IFNAMSIZ bounds.
func ValidateInterfaceName(name string) error {
	if len(name) == 0 || len(name) > 15 {
		return fmt.Errorf("%w: %q", ErrInvalidInterface, name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("%w: invalid char %q in %q", ErrInvalidInterface, c, name)
		}
	}
	return nil
}

// ParseDump parses the tab-separated output of `wg show <iface> dump`.
func ParseDump(iface, raw string) (InterfaceStatus, error) {
	if len(raw) > maxOutputBytes {
		return InterfaceStatus{Interface: iface}, ErrOutputTooLarge
	}
	status := InterfaceStatus{
		Interface: iface,
	}

	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return status, errors.New("empty wg dump output")
	}

	ifaceFields := strings.Split(lines[0], "\t")
	if len(ifaceFields) < 4 {
		return status, fmt.Errorf("malformed interface line: expected >= 4 fields, got %d", len(ifaceFields))
	}
	status.PublicKey = sanitizeField(ifaceFields[1])
	if ifaceFields[2] != "" && ifaceFields[2] != "(none)" {
		port, err := strconv.Atoi(ifaceFields[2])
		if err != nil {
			return status, fmt.Errorf("invalid listen port %q: %w", ifaceFields[2], err)
		}
		status.ListenPort = port
	}

	for idx, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 8 {
			return status, fmt.Errorf("malformed peer line %d: expected >= 8 fields, got %d", idx+1, len(fields))
		}

		pubKey := sanitizeField(fields[0])
		if pubKey == "" {
			return status, fmt.Errorf("peer %d has empty or invalid public key", idx+1)
		}

		allowed, err := parseAllowedIPs(fields[3])
		if err != nil {
			return status, fmt.Errorf("peer %d allowed-ips: %w", idx+1, err)
		}
		hs, _ := strconv.ParseInt(fields[4], 10, 64)
		rx, _ := strconv.ParseInt(fields[5], 10, 64)
		tx, _ := strconv.ParseInt(fields[6], 10, 64)

		status.Peers = append(status.Peers, Peer{
			PublicKey:           pubKey,
			Endpoint:            sanitizeField(fields[2]),
			AllowedIPs:          allowed,
			LatestHandshakeUnix: hs,
			TransferRxBytes:     rx,
			TransferTxBytes:     tx,
			PersistentKeepalive: sanitizeField(fields[7]),
		})
	}

	return status, nil
}

func sanitizeField(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func parseAllowedIPs(raw string) ([]netip.Prefix, error) {
	if raw == "" || raw == "(none)" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("invalid prefix %q: %w", p, err)
		}
		out = append(out, prefix)
	}
	return out, nil
}

// FindPeerForIP returns the first peer whose AllowedIPs contains ip.
func (s InterfaceStatus) FindPeerForIP(ip netip.Addr) (Peer, bool) {
	if !ip.IsValid() {
		return Peer{}, false
	}
	for _, p := range s.Peers {
		for _, prefix := range p.AllowedIPs {
			if prefix.Contains(ip) {
				return p, true
			}
		}
	}
	return Peer{}, false
}
