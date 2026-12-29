package machine

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func TestMachineCreation(t *testing.T) {
	ip := netip.MustParseAddr("10.10.0.15")
	now := time.Now()

	//New machine instance
	m := Machine{
		ID:        "machine-001",
		Hostname:  "desktop",
		IP:        ip,
		Status:    StatusConnected,
		CreatedAt: now,
	}

	if m.ID != "machine-001" {
		t.Errorf("expected machine-001, got %s", m.ID)
	}

	if m.Hostname != "desktop" {
		t.Errorf("expected desktop, got %s", m.Hostname)
	}

	if m.IP != ip {
		t.Errorf("expected %v, got %v", ip, m.IP)
	}

	if m.Status != StatusConnected {
		t.Errorf("expected connected, got %s", m.Status)
	}

	if !m.CreatedAt.Equal(now) {
		t.Errorf("expected %v, got %v", now, m.CreatedAt)
	}
}

func TestMachineJSON(t *testing.T) {
	//New machine instance
	m := Machine{
		ID:       "machine-001",
		Hostname: "desktop",
		IP:       netip.MustParseAddr("10.10.0.15"),
		Status:   StatusConnected,
	}

	data, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("failed to marshal machine: %v", err)
	}

	var decoded Machine

	err = json.Unmarshal(data, &decoded)
	if err != nil {
		t.Fatalf("failed to unmarshal machine: %v", err)
	}

	if decoded.ID != m.ID {
		t.Errorf("expected ID %s, got %s", m.ID, decoded.ID)
	}

	if decoded.Hostname != m.Hostname {
		t.Errorf("expected hostname %s, got %s", m.Hostname, decoded.Hostname)
	}

	if decoded.IP != m.IP {
		t.Errorf("expected IP %v, got %v", m.IP, decoded.IP)
	}

	if decoded.Status != m.Status {
		t.Errorf("expected status %s, got %s", m.Status, decoded.Status)
	}
}

func TestMachineStatus(t *testing.T) {
	tests := []struct {
		name   string
		status Status
	}{
		{"connected", StatusConnected},
		{"disconnected", StatusDisconnected},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.status == "" {
				t.Fatal("status should not be empty")
			}
			if !tt.status.IsValid() {
				t.Fatalf("expected status %q to be valid", tt.status)
			}
		})
	}
}

func TestMachineValidate(t *testing.T) {
	validIP := netip.MustParseAddr("10.10.0.2")

	tests := []struct {
		name    string
		machine Machine
		wantErr bool
	}{
		{
			name: "valid connected machine",
			machine: Machine{
				ID:        "m1",
				Hostname:  "desktop",
				IP:        validIP,
				Status:    StatusConnected,
				CreatedAt: time.Now().UTC(),
			},
			wantErr: false,
		},
		{
			name: "valid disconnected machine",
			machine: Machine{
				ID:       "m2",
				Hostname: "laptop",
				IP:       validIP,
				Status:   StatusDisconnected,
			},
			wantErr: false,
		},
		{
			name: "empty ID",
			machine: Machine{
				ID:       "  ",
				Hostname: "desktop",
				IP:       validIP,
				Status:   StatusConnected,
			},
			wantErr: true,
		},
		{
			name: "empty hostname",
			machine: Machine{
				ID:       "m1",
				Hostname: "",
				IP:       validIP,
				Status:   StatusConnected,
			},
			wantErr: true,
		},
		{
			name: "invalid zero IP",
			machine: Machine{
				ID:       "m1",
				Hostname: "desktop",
				Status:   StatusConnected,
			},
			wantErr: true,
		},
		{
			name: "IPv6 rejected",
			machine: Machine{
				ID:       "m1",
				Hostname: "desktop",
				IP:       netip.MustParseAddr("fd00::1"),
				Status:   StatusConnected,
			},
			wantErr: true,
		},
		{
			name: "invalid status",
			machine: Machine{
				ID:       "m1",
				Hostname: "desktop",
				IP:       validIP,
				Status:   Status("unknown"),
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.machine.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestMachineInvalidJSON(t *testing.T) {
	var m Machine
	if err := json.Unmarshal([]byte(`{"id":"m1","ip":"not-an-ip"}`), &m); err == nil {
		t.Fatal("expected error unmarshaling invalid IP")
	}
	if err := json.Unmarshal([]byte(`{invalid`), &m); err == nil {
		t.Fatal("expected error unmarshaling malformed JSON")
	}
}
