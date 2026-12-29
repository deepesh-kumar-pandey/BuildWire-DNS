package machine

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Status represents the operational state of a registered machine.
type Status string

const (
	StatusConnected    Status = "connected"
	StatusDisconnected Status = "disconnected"
)

var (
	ErrEmptyID       = errors.New("machine ID must not be empty")
	ErrInvalidID     = errors.New("machine ID contains invalid characters or exceeds 128 bytes")
	ErrEmptyHostname = errors.New("machine hostname must not be empty")
	ErrInvalidIP     = errors.New("machine IP must be a valid IPv4 address")
	ErrInvalidStatus = errors.New("machine status must be connected or disconnected")
)

const maxIDLength = 128

// Machine represents a peer machine registered in BuildWire-DNS.
type Machine struct {
	ID        string     `json:"id"`
	Hostname  string     `json:"hostname"`
	IP        netip.Addr `json:"ip"`
	Status    Status     `json:"status"`
	CreatedAt time.Time  `json:"created_at"`
}

// IsValid reports whether s is a supported machine status.
func (s Status) IsValid() bool {
	return s == StatusConnected || s == StatusDisconnected
}

// ValidateID checks that id is non-empty, <= 128 bytes, and contains only
// safe ASCII identifier characters [A-Za-z0-9._-] without path traversal.
func ValidateID(id string) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return ErrEmptyID
	}
	if trimmed != id || len(id) > maxIDLength || strings.Contains(id, "..") {
		return fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("%w: invalid byte 0x%02x", ErrInvalidID, c)
		}
	}
	return nil
}

// Validate checks that the machine's fields are well-formed.
func (m Machine) Validate() error {
	if err := ValidateID(m.ID); err != nil {
		return err
	}
	if strings.TrimSpace(m.Hostname) == "" {
		return ErrEmptyHostname
	}
	if !m.IP.IsValid() || !m.IP.Is4() {
		return fmt.Errorf("%w: %v", ErrInvalidIP, m.IP)
	}
	if !m.Status.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidStatus, m.Status)
	}
	return nil
}
