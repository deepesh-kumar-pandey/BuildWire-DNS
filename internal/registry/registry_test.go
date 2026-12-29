package registry

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/allocator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/machine"
)

func newTestRegistry(t *testing.T, cidr string) *Registry {
	t.Helper()
	alloc, err := allocator.NewAllocatorWithPrefix(cidr)
	if err != nil {
		t.Fatalf("NewAllocatorWithPrefix(%s) failed: %v", cidr, err)
	}
	reg, err := NewRegistry(alloc)
	if err != nil {
		t.Fatalf("NewRegistry failed: %v", err)
	}
	return reg
}

func TestNewRegistryNilAllocator(t *testing.T) {
	if _, err := NewRegistry(nil); !errors.Is(err, ErrNilAllocator) {
		t.Fatalf("expected ErrNilAllocator, got %v", err)
	}
}

func TestHostnameNormalizationAndValidation(t *testing.T) {
	valid := map[string]string{
		"Desktop":         "desktop",
		"SERVER.wiredns.": "server.wiredns",
		"  my-node-01  ":  "my-node-01",
		"a.b.c":           "a.b.c",
	}
	for in, want := range valid {
		got, err := NormalizeHostname(in)
		if err != nil {
			t.Errorf("NormalizeHostname(%q) unexpected error: %v", in, err)
		}
		if got != want {
			t.Errorf("NormalizeHostname(%q) = %q, want %q", in, got, want)
		}
	}

	invalid := []string{
		"",
		"   ",
		".",
		"-bad",
		"bad-",
		"bad..host",
		".leading",
		"bad_underscore",
		"space host",
		"toolong-" + string(make([]byte, 250)),
	}
	for _, in := range invalid {
		if _, err := NormalizeHostname(in); err == nil {
			t.Errorf("NormalizeHostname(%q) expected error, got nil", in)
		}
	}
}

func TestRegisterLookupDeregisterAndRollback(t *testing.T) {
	// /30 has 2 usable IPs (.1, .2).
	reg := newTestRegistry(t, "10.10.0.0/30")

	m1, err := reg.Register("m1", "Desktop")
	if err != nil {
		t.Fatalf("Register m1 failed: %v", err)
	}
	if m1.Hostname != "desktop" {
		t.Fatalf("expected normalized hostname desktop, got %s", m1.Hostname)
	}

	// Duplicate ID must not leak an allocated IP.
	if _, err := reg.Register("m1", "other"); !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("expected ErrDuplicateID, got %v", err)
	}
	if stats := reg.AllocatorStats(); stats.Allocated != 1 {
		t.Fatalf("expected 1 allocated IP after failed duplicate ID, got %d", stats.Allocated)
	}

	// Duplicate hostname (case-insensitive) must not leak an allocated IP.
	if _, err := reg.Register("m2", "DESKTOP"); !errors.Is(err, ErrDuplicateHostname) {
		t.Fatalf("expected ErrDuplicateHostname, got %v", err)
	}
	if stats := reg.AllocatorStats(); stats.Allocated != 1 {
		t.Fatalf("expected 1 allocated IP after failed duplicate hostname, got %d", stats.Allocated)
	}

	// Register second machine; should succeed using the remaining IP.
	m2, err := reg.Register("m2", "server")
	if err != nil {
		t.Fatalf("Register m2 failed: %v", err)
	}

	// Lookups by ID, hostname, and IP.
	if got, err := reg.GetByID("m1"); err != nil || got.IP != m1.IP {
		t.Fatalf("GetByID failed: %v, %+v", err, got)
	}
	if got, err := reg.GetByHostname("SERVER."); err != nil || got.ID != m2.ID {
		t.Fatalf("GetByHostname failed: %v, %+v", err, got)
	}
	if got, err := reg.GetByIP(m1.IP); err != nil || got.ID != m1.ID {
		t.Fatalf("GetByIP failed: %v, %+v", err, got)
	}

	// Update status.
	if err := reg.UpdateStatus("m1", machine.StatusDisconnected); err != nil {
		t.Fatalf("UpdateStatus failed: %v", err)
	}
	if got, _ := reg.GetByID("m1"); got.Status != machine.StatusDisconnected {
		t.Fatalf("expected disconnected, got %s", got.Status)
	}
	if err := reg.UpdateStatus("m1", machine.Status("bogus")); err == nil {
		t.Fatal("expected error for invalid status")
	}

	// Deregister m1 and verify all indexes and IP are cleaned up.
	if err := reg.Deregister("m1"); err != nil {
		t.Fatalf("Deregister m1 failed: %v", err)
	}
	if _, err := reg.GetByID("m1"); !errors.Is(err, ErrMachineNotFound) {
		t.Fatalf("expected ErrMachineNotFound by ID, got %v", err)
	}
	if _, err := reg.GetByHostname("desktop"); !errors.Is(err, ErrMachineNotFound) {
		t.Fatalf("expected ErrMachineNotFound by hostname, got %v", err)
	}
	if _, err := reg.GetByIP(m1.IP); !errors.Is(err, ErrMachineNotFound) {
		t.Fatalf("expected ErrMachineNotFound by IP, got %v", err)
	}
	if stats := reg.AllocatorStats(); stats.Allocated != 1 {
		t.Fatalf("expected 1 allocated IP after deregister, got %d", stats.Allocated)
	}

	// Re-registering using freed IP should succeed.
	m3, err := reg.Register("m3", "laptop")
	if err != nil {
		t.Fatalf("Register m3 after deregister failed: %v", err)
	}
	if m3.IP != m1.IP {
		t.Fatalf("expected freed IP %s to be reused, got %s", m1.IP, m3.IP)
	}
}

func TestRegisterExistingDuplicateIP(t *testing.T) {
	reg := newTestRegistry(t, "10.10.0.0/24")
	m1, err := reg.Register("m1", "desktop")
	if err != nil {
		t.Fatal(err)
	}

	dup := machine.Machine{
		ID:       "m2",
		Hostname: "server",
		IP:       m1.IP,
		Status:   machine.StatusConnected,
	}
	if _, err := reg.RegisterExisting(dup); !errors.Is(err, ErrDuplicateIP) {
		t.Fatalf("expected ErrDuplicateIP, got %v", err)
	}
}

func TestConcurrentRegistryOperations(t *testing.T) {
	reg := newTestRegistry(t, "10.10.0.0/24")

	const workers = 20
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("m-%02d", idx)
			host := fmt.Sprintf("node-%02d", idx)
			m, err := reg.Register(id, host)
			if err != nil {
				t.Errorf("concurrent Register(%s) failed: %v", id, err)
				return
			}
			if _, err := reg.GetByHostname(host); err != nil {
				t.Errorf("concurrent GetByHostname(%s) failed: %v", host, err)
			}
			if _, err := reg.GetByIP(m.IP); err != nil {
				t.Errorf("concurrent GetByIP(%s) failed: %v", m.IP, err)
			}
			_ = reg.List()
		}(i)
	}
	wg.Wait()

	if reg.Count() != workers {
		t.Fatalf("expected %d machines, got %d", workers, reg.Count())
	}
}

func BenchmarkRegistryLookupByHostname(b *testing.B) {
	alloc, _ := allocator.NewAllocatorWithPrefix("10.10.0.0/16")
	reg, _ := NewRegistry(alloc)
	for i := range 500 {
		_, _ = reg.Register(fmt.Sprintf("m-%d", i), fmt.Sprintf("host-%d", i))
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := reg.GetByHostname("host-250"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRegistryLookupByIP(b *testing.B) {
	alloc, _ := allocator.NewAllocatorWithPrefix("10.10.0.0/16")
	reg, _ := NewRegistry(alloc)
	var targetIP netip.Addr
	for i := range 500 {
		m, _ := reg.Register(fmt.Sprintf("m-%d", i), fmt.Sprintf("host-%d", i))
		if i == 250 {
			targetIP = m.IP
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := reg.GetByIP(targetIP); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRegistryRegister(b *testing.B) {
	alloc, _ := allocator.NewAllocatorWithPrefix("10.0.0.0/8")
	reg, _ := NewRegistry(alloc)
	ids := make([]string, b.N)
	hosts := make([]string, b.N)
	for i := 0; i < b.N; i++ {
		ids[i] = fmt.Sprintf("m-%d", i)
		hosts[i] = fmt.Sprintf("host-%d", i)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := reg.Register(ids[i], hosts[i]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRegistryConcurrentLookup(b *testing.B) {
	alloc, _ := allocator.NewAllocatorWithPrefix("10.10.0.0/16")
	reg, _ := NewRegistry(alloc)
	for i := range 500 {
		_, _ = reg.Register(fmt.Sprintf("m-%d", i), fmt.Sprintf("host-%d", i))
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := reg.GetByHostname("host-250"); err != nil {
				b.Fatal(err)
			}
		}
	})
}
