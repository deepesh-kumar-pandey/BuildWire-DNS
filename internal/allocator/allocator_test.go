package allocator

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
)

func TestNewAllocatorDefaults(t *testing.T) {
	a, err := NewAllocator()
	if err != nil {
		t.Fatalf("NewAllocator() failed: %v", err)
	}
	if a.Subnet().String() != "10.10.0.0/24" {
		t.Fatalf("expected 10.10.0.0/24, got %s", a.Subnet())
	}
	stats := a.Stats()
	if stats.Total != 254 || stats.Allocated != 0 || stats.Available != 254 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestInvalidPrefixesAndSmallSubnets(t *testing.T) {
	invalid := []string{
		"",
		"not-a-cidr",
		"10.10.0.1",
		"fd00::/64",
		"10.10.0.1/32",
	}
	for _, cidr := range invalid {
		if _, err := NewAllocatorWithPrefix(cidr); err == nil {
			t.Errorf("expected error for prefix %q, got nil", cidr)
		}
	}

	// /31 RFC 3021 has 2 usable addresses.
	a31, err := NewAllocatorWithPrefix("10.10.0.0/31")
	if err != nil {
		t.Fatalf("expected /31 to succeed, got %v", err)
	}
	ip1, err := a31.Allocate()
	if err != nil {
		t.Fatalf("first /31 allocate failed: %v", err)
	}
	ip2, err := a31.Allocate()
	if err != nil {
		t.Fatalf("second /31 allocate failed: %v", err)
	}
	if ip1 == ip2 {
		t.Fatalf("expected distinct IPs, got %s", ip1)
	}
	if _, err := a31.Allocate(); !errors.Is(err, ErrSubnetExhausted) {
		t.Fatalf("expected ErrSubnetExhausted, got %v", err)
	}
}

func TestBoundaryAddressesAndExhaustion(t *testing.T) {
	// /30 has 4 total addresses: .0 (network), .1, .2 (usable), .3 (broadcast).
	a, err := NewAllocatorWithPrefix("10.10.0.0/30")
	if err != nil {
		t.Fatalf("NewAllocatorWithPrefix(/30) failed: %v", err)
	}

	networkAddr := netip.MustParseAddr("10.10.0.0")
	broadcastAddr := netip.MustParseAddr("10.10.0.3")

	ip1, err := a.Allocate()
	if err != nil {
		t.Fatalf("Allocate 1 failed: %v", err)
	}
	ip2, err := a.Allocate()
	if err != nil {
		t.Fatalf("Allocate 2 failed: %v", err)
	}

	if ip1 == networkAddr || ip1 == broadcastAddr || ip2 == networkAddr || ip2 == broadcastAddr {
		t.Fatalf("allocated network or broadcast address: %s, %s", ip1, ip2)
	}
	if ip1 == ip2 {
		t.Fatalf("allocated duplicate IP %s", ip1)
	}

	if _, err := a.Allocate(); !errors.Is(err, ErrSubnetExhausted) {
		t.Fatalf("expected ErrSubnetExhausted, got %v", err)
	}

	if err := a.AllocateSpecific(networkAddr); !errors.Is(err, ErrAddressOutOfRange) {
		t.Fatalf("expected ErrAddressOutOfRange for network addr, got %v", err)
	}
	if err := a.AllocateSpecific(broadcastAddr); !errors.Is(err, ErrAddressOutOfRange) {
		t.Fatalf("expected ErrAddressOutOfRange for broadcast addr, got %v", err)
	}
}

func TestReleaseAndReuse(t *testing.T) {
	a, err := NewAllocatorWithPrefix("10.10.0.0/30")
	if err != nil {
		t.Fatalf("NewAllocatorWithPrefix failed: %v", err)
	}

	ip1, err := a.Allocate()
	if err != nil {
		t.Fatalf("Allocate 1 failed: %v", err)
	}
	ip2, err := a.Allocate()
	if err != nil {
		t.Fatalf("Allocate 2 failed: %v", err)
	}

	if err := a.Release(ip1); err != nil {
		t.Fatalf("Release(%s) failed: %v", ip1, err)
	}
	if err := a.Release(ip1); !errors.Is(err, ErrAddressNotAllocated) {
		t.Fatalf("expected ErrAddressNotAllocated on double release, got %v", err)
	}

	reused, err := a.Allocate()
	if err != nil {
		t.Fatalf("re-allocate failed: %v", err)
	}
	if reused != ip1 {
		t.Fatalf("expected released IP %s to be reused, got %s", ip1, reused)
	}
	if !a.IsAllocated(ip2) || !a.IsAllocated(reused) {
		t.Fatal("expected both IPs to be marked allocated")
	}
}

func TestAllocateSpecific(t *testing.T) {
	a, err := NewAllocatorWithPrefix("10.10.0.0/29")
	if err != nil {
		t.Fatalf("NewAllocatorWithPrefix failed: %v", err)
	}

	target := netip.MustParseAddr("10.10.0.3")
	if err := a.AllocateSpecific(target); err != nil {
		t.Fatalf("AllocateSpecific(%s) failed: %v", target, err)
	}
	if err := a.AllocateSpecific(target); !errors.Is(err, ErrAddressAlreadyAllocated) {
		t.Fatalf("expected ErrAddressAlreadyAllocated, got %v", err)
	}
	if err := a.AllocateSpecific(netip.MustParseAddr("192.168.1.1")); !errors.Is(err, ErrAddressOutOfRange) {
		t.Fatalf("expected ErrAddressOutOfRange, got %v", err)
	}

	// Exhaust remaining 5 addresses and verify target is never re-issued.
	seen := map[netip.Addr]bool{target: true}
	for range 5 {
		ip, err := a.Allocate()
		if err != nil {
			t.Fatalf("Allocate failed: %v", err)
		}
		if seen[ip] {
			t.Fatalf("duplicate IP allocated: %s", ip)
		}
		seen[ip] = true
	}
	if _, err := a.Allocate(); !errors.Is(err, ErrSubnetExhausted) {
		t.Fatalf("expected ErrSubnetExhausted, got %v", err)
	}
}

func TestConcurrentAllocationAndRelease(t *testing.T) {
	a, err := NewAllocatorWithPrefix("10.10.0.0/24")
	if err != nil {
		t.Fatalf("NewAllocatorWithPrefix failed: %v", err)
	}

	const workers = 16
	const iters = 15

	var wg sync.WaitGroup
	var mu sync.Mutex
	active := make(map[netip.Addr]struct{})

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iters {
				ip, err := a.Allocate()
				if err != nil {
					t.Errorf("concurrent Allocate failed: %v", err)
					return
				}
				mu.Lock()
				if _, dup := active[ip]; dup {
					mu.Unlock()
					t.Errorf("duplicate IP allocated concurrently: %s", ip)
					return
				}
				active[ip] = struct{}{}
				mu.Unlock()

				mu.Lock()
				delete(active, ip)
				mu.Unlock()

				if err := a.Release(ip); err != nil {
					t.Errorf("concurrent Release(%s) failed: %v", ip, err)
					return
				}
			}
		}()
	}

	wg.Wait()
	if stats := a.Stats(); stats.Allocated != 0 {
		t.Fatalf("expected 0 allocated after releases, got %d", stats.Allocated)
	}
}

func BenchmarkAllocateRelease(b *testing.B) {
	a, err := NewAllocatorWithPrefix("10.10.0.0/16")
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ip, err := a.Allocate()
		if err != nil {
			b.Fatal(err)
		}
		if err := a.Release(ip); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAllocate(b *testing.B) {
	a, err := NewAllocatorWithPrefix("10.0.0.0/8")
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := a.Allocate(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRelease(b *testing.B) {
	a, err := NewAllocatorWithPrefix("10.0.0.0/8")
	if err != nil {
		b.Fatal(err)
	}

	ips := make([]netip.Addr, b.N)
	for i := 0; i < b.N; i++ {
		ip, err := a.Allocate()
		if err != nil {
			b.Fatal(err)
		}
		ips[i] = ip
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := a.Release(ips[i]); err != nil {
			b.Fatal(err)
		}
	}
}
