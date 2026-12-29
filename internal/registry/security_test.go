package registry

import (
	"errors"
	"strings"
	"testing"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/machine"
)

func TestMaliciousMachineIDsRejected(t *testing.T) {
	reg := newTestRegistry(t, "10.10.0.0/24")

	badIDs := []string{
		"../etc/passwd",
		"m1/../../secret",
		`m1\..\..\secret`,
		"m1\x1b[31mred",
		"m1\nFAKE_LOG",
		"m1\r\n",
		"m1\x00null",
		"m1 with spaces",
		strings.Repeat("a", 129),
	}

	for _, id := range badIDs {
		if _, err := reg.Register(id, "validhost"); !errors.Is(err, machine.ErrInvalidID) && !errors.Is(err, machine.ErrEmptyID) {
			t.Errorf("Register(%q) expected ErrInvalidID, got %v", id, err)
		}
	}

	if stats := reg.AllocatorStats(); stats.Allocated != 0 {
		t.Fatalf("expected 0 allocated IPs after rejected IDs, got %d", stats.Allocated)
	}
}

func TestMaliciousHostnamesRejected(t *testing.T) {
	reg := newTestRegistry(t, "10.10.0.0/24")

	badHosts := []string{
		"host\x1b[2J",
		"host\nline",
		"host/path",
		`host\path`,
		"host\x00name",
		"host;whoami",
		"-leading",
		"trailing-",
	}

	for i, h := range badHosts {
		if _, err := reg.Register("m1", h); !errors.Is(err, ErrInvalidHostname) {
			t.Errorf("case %d Register(%q) expected ErrInvalidHostname, got %v", i, h, err)
		}
	}
}

func FuzzHostname(f *testing.F) {
	f.Add("desktop")
	f.Add("Server.WireDNS.")
	f.Add("bad..host")
	f.Add("-invalid")
	f.Add("host\x1b[31m")
	f.Add("../etc/passwd")

	f.Fuzz(func(t *testing.T, raw string) {
		norm, err := NormalizeHostname(raw)
		if err != nil {
			return
		}
		if norm == "" || len(norm) > 253 || strings.HasSuffix(norm, ".") {
			t.Fatalf("invalid normalized hostname %q from %q", norm, raw)
		}
	})
}
