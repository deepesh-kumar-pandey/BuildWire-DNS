package dnsserver

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/allocator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/registry"
)

func startTestServer(t *testing.T) (*Server, *registry.Registry) {
	t.Helper()
	alloc, err := allocator.NewAllocatorWithPrefix("10.10.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.NewRegistry(alloc)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(reg, Options{
		ListenAddress: "127.0.0.1:0",
		Domain:        "wiredns",
		TTL:           60,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.ShutdownWithTimeout(2 * time.Second)
	})
	return srv, reg
}

func queryDNS(t *testing.T, netProto, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	c := &dns.Client{Net: netProto, Timeout: 2 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("DNS %s query for %s failed: %v", netProto, name, err)
	}
	return resp
}

func TestDNSResolutionUDPAndTCP(t *testing.T) {
	srv, reg := startTestServer(t)
	m, err := reg.Register("m1", "desktop")
	if err != nil {
		t.Fatal(err)
	}

	for _, proto := range []string{"udp", "tcp"} {
		resp := queryDNS(t, proto, srv.Addr(), "Desktop.WireDNS", dns.TypeA)
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("%s: expected NOERROR, got %s", proto, dns.RcodeToString[resp.Rcode])
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("%s: expected 1 answer, got %d", proto, len(resp.Answer))
		}
		a, ok := resp.Answer[0].(*dns.A)
		if !ok {
			t.Fatalf("%s: expected A record, got %T", proto, resp.Answer[0])
		}
		if a.A.String() != m.IP.String() {
			t.Fatalf("%s: expected IP %s, got %s", proto, m.IP, a.A)
		}
		if a.Hdr.Ttl != 60 {
			t.Fatalf("%s: expected TTL 60, got %d", proto, a.Hdr.Ttl)
		}
	}
}

func TestDNSUnknownNXDOMAINAndUnsupportedType(t *testing.T) {
	srv, reg := startTestServer(t)
	if _, err := reg.Register("m1", "server"); err != nil {
		t.Fatal(err)
	}

	// Unknown hostname -> NXDOMAIN.
	resp := queryDNS(t, "udp", srv.Addr(), "unknown.wiredns", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN, got %s", dns.RcodeToString[resp.Rcode])
	}

	// Outside domain -> NXDOMAIN.
	resp = queryDNS(t, "udp", srv.Addr(), "server.example.com", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for outside domain, got %s", dns.RcodeToString[resp.Rcode])
	}

	// Known hostname with unsupported type (AAAA) -> NOERROR with 0 answers.
	resp = queryDNS(t, "udp", srv.Addr(), "server.wiredns", dns.TypeAAAA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("expected NODATA for AAAA, got rcode=%s answers=%d", dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}
}

func TestDNSReflectsDeregistration(t *testing.T) {
	srv, reg := startTestServer(t)
	if _, err := reg.Register("m1", "laptop"); err != nil {
		t.Fatal(err)
	}

	resp := queryDNS(t, "udp", srv.Addr(), "laptop.wiredns", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected A record before deregister, got %s", dns.RcodeToString[resp.Rcode])
	}

	if err := reg.Deregister("m1"); err != nil {
		t.Fatal(err)
	}

	resp = queryDNS(t, "udp", srv.Addr(), "laptop.wiredns", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN after deregister, got %s", dns.RcodeToString[resp.Rcode])
	}
}

func TestDNSMalformedRequest(t *testing.T) {
	srv, _ := startTestServer(t)

	// Query with 0 questions.
	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(dns.Msg)
	m.Id = dns.Id()
	resp, _, err := c.Exchange(m, srv.Addr())
	if err != nil {
		t.Fatalf("exchange failed: %v", err)
	}
	if resp.Rcode != dns.RcodeFormatError {
		t.Fatalf("expected FORMERR for empty question, got %s", dns.RcodeToString[resp.Rcode])
	}
}

func TestDNSStatusAndGracefulShutdown(t *testing.T) {
	srv, reg := startTestServer(t)
	_, _ = reg.Register("m1", "desktop")

	_ = queryDNS(t, "udp", srv.Addr(), "desktop.wiredns", dns.TypeA)
	st := srv.Status()
	if !st.Running || !st.UDPRunning || !st.TCPRunning {
		t.Fatalf("expected server running, got %+v", st)
	}
	if st.Stats.TotalQueries != 1 || st.Stats.ARecordHits != 1 {
		t.Fatalf("unexpected stats: %+v", st.Stats)
	}

	if err := srv.ShutdownWithTimeout(2 * time.Second); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	st = srv.Status()
	if st.Running {
		t.Fatal("expected Running=false after shutdown")
	}
}

type noopResponseWriter struct{}

func (noopResponseWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
}
func (noopResponseWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (noopResponseWriter) WriteMsg(*dns.Msg) error     { return nil }
func (noopResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (noopResponseWriter) Close() error                { return nil }
func (noopResponseWriter) TsigStatus() error           { return nil }
func (noopResponseWriter) TsigTimersOnly(bool)         {}
func (noopResponseWriter) Hijack()                     {}

func BenchmarkDNSHandleQuery(b *testing.B) {
	alloc, _ := allocator.NewAllocatorWithPrefix("10.10.0.0/24")
	reg, _ := registry.NewRegistry(alloc)
	_, _ = reg.Register("m1", "desktop")
	srv, _ := New(reg, Options{Domain: "wiredns", TTL: 60})

	req := new(dns.Msg)
	req.SetQuestion("desktop.wiredns.", dns.TypeA)
	var w noopResponseWriter

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		srv.HandleQueryForTest(w, req)
	}
}

func BenchmarkDNSConcurrentLookup(b *testing.B) {
	alloc, _ := allocator.NewAllocatorWithPrefix("10.10.0.0/24")
	reg, _ := registry.NewRegistry(alloc)
	_, _ = reg.Register("m1", "desktop")
	srv, _ := New(reg, Options{Domain: "wiredns", TTL: 60})

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		req := new(dns.Msg)
		req.SetQuestion("desktop.wiredns.", dns.TypeA)
		var w noopResponseWriter
		for pb.Next() {
			srv.HandleQueryForTest(w, req)
		}
	})
}

func TestDNSConcurrentNetworkQueries(t *testing.T) {
	srv, reg := startTestServer(t)
	_, _ = reg.Register("m1", "desktop")

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := queryDNS(t, "udp", srv.Addr(), "desktop.wiredns", dns.TypeA)
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Errorf("unexpected response: %+v", resp)
			}
		}()
	}
	wg.Wait()
}
