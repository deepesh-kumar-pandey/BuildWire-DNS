package dnsserver

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/allocator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/registry"
)

func TestDNSSecurityPolicies(t *testing.T) {
	srv, reg := startTestServer(t)
	if _, err := reg.Register("m1", "desktop"); err != nil {
		t.Fatal(err)
	}

	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}

	// 1. Recursion must never be advertised as available even when RD=1.
	req := new(dns.Msg)
	req.SetQuestion("desktop.wiredns.", dns.TypeA)
	req.RecursionDesired = true
	resp, _, err := c.Exchange(req, srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if resp.RecursionAvailable {
		t.Fatal("RecursionAvailable must be false")
	}
	if !resp.Authoritative {
		t.Fatal("Authoritative must be true")
	}

	// 2. Multi-question requests must be rejected with FORMERR.
	multi := new(dns.Msg)
	multi.Id = dns.Id()
	multi.Question = []dns.Question{
		{Name: "desktop.wiredns.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		{Name: "server.wiredns.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}
	resp, _, err = c.Exchange(multi, srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != dns.RcodeFormatError {
		t.Fatalf("expected FORMERR for multi-question query, got %s", dns.RcodeToString[resp.Rcode])
	}

	// 3. Raw malformed UDP packet must not crash the server.
	conn, err := net.DialTimeout("udp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte{0xff, 0xff, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef})
	_ = conn.Close()

	// Server must still respond normally afterward.
	okResp := queryDNS(t, "udp", srv.Addr(), "desktop.wiredns", dns.TypeA)
	if okResp.Rcode != dns.RcodeSuccess || len(okResp.Answer) != 1 {
		t.Fatalf("server unhealthy after malformed packet: %+v", okResp)
	}
}

func FuzzDNSQueryName(f *testing.F) {
	f.Add("desktop.wiredns.")
	f.Add("DESKTOP.WIREDNS.")
	f.Add("unknown.wiredns.")
	f.Add("example.com.")
	f.Add("")
	f.Add("bad..label.wiredns.")
	f.Add("-bad.wiredns.")

	alloc, _ := allocator.NewAllocatorWithPrefix("10.10.0.0/24")
	reg, _ := registry.NewRegistry(alloc)
	_, _ = reg.Register("m1", "desktop")
	srv, _ := New(reg, Options{Domain: "wiredns", TTL: 60})

	f.Fuzz(func(t *testing.T, name string) {
		req := new(dns.Msg)
		req.Id = 1
		req.Question = []dns.Question{{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}}
		var w noopResponseWriter
		srv.HandleQueryForTest(w, req)
	})
}
