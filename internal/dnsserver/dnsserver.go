package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/machine"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/registry"
)

const (
	DefaultListenAddress = "127.0.0.1:5353"
	DefaultDomain        = "wiredns"
	DefaultTTL           = uint32(60)
	DefaultReqTimeout    = 3 * time.Second
	DefaultMaxConcurrent = 1024
	defaultMaxTCPQueries = 128
)

// Options configures a DNS Server instance.
type Options struct {
	ListenAddress  string
	Domain         string
	TTL            uint32
	RequestTimeout time.Duration
	MaxConcurrent  int
	Logger         *slog.Logger
}

// QueryStats holds atomic counters for observed DNS queries.
type QueryStats struct {
	TotalQueries         uint64
	ARecordHits          uint64
	NXDomainCount        uint64
	UnsupportedTypeCount uint64
	ErrorCount           uint64
}

// Status describes the current runtime state of the DNS server.
type Status struct {
	Running    bool
	UDPRunning bool
	TCPRunning bool
	ListenAddr string
	Domain     string
	TTL        uint32
	Stats      QueryStats
}

// Server is an authoritative UDP and TCP DNS server backed by a machine Registry.
type Server struct {
	reg            *registry.Registry
	listenAddr     string
	domain         string
	ttl            uint32
	requestTimeout time.Duration
	sem            chan struct{}
	logger         *slog.Logger

	mu         sync.Mutex
	running    bool
	udpRunning bool
	tcpRunning bool
	actualAddr string
	udpServer  *dns.Server
	tcpServer  *dns.Server

	totalQueries    atomic.Uint64
	aRecordHits     atomic.Uint64
	nxdomainCount   atomic.Uint64
	unsupportedType atomic.Uint64
	errorCount      atomic.Uint64
}

// New creates a new DNS Server backed by reg.
func New(reg *registry.Registry, opts Options) (*Server, error) {
	if reg == nil {
		return nil, errors.New("registry must not be nil")
	}
	listenAddr := strings.TrimSpace(opts.ListenAddress)
	if listenAddr == "" {
		listenAddr = DefaultListenAddress
	}
	domainRaw := strings.TrimSpace(opts.Domain)
	if domainRaw == "" {
		domainRaw = DefaultDomain
	}
	domain, err := registry.NormalizeHostname(domainRaw)
	if err != nil {
		return nil, fmt.Errorf("invalid DNS domain %q: %w", opts.Domain, err)
	}
	ttl := opts.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	reqTimeout := opts.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = DefaultReqTimeout
	}
	maxConc := opts.MaxConcurrent
	if maxConc <= 0 {
		maxConc = DefaultMaxConcurrent
	}

	return &Server{
		reg:            reg,
		listenAddr:     listenAddr,
		domain:         domain,
		ttl:            ttl,
		requestTimeout: reqTimeout,
		sem:            make(chan struct{}, maxConc),
		logger:         logger,
	}, nil
}

// Start binds UDP and TCP listeners and begins serving DNS requests.
// If listenAddr uses port 0, both listeners bind to the same dynamically assigned port.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return errors.New("dns server already running")
	}

	pc, err := net.ListenPacket("udp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", s.listenAddr, err)
	}

	// If port 0 was requested, reuse the UDP port for TCP so both protocols share the same endpoint.
	tcpListenAddr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", tcpListenAddr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("listen tcp %s: %w", tcpListenAddr, err)
	}

	handler := dns.HandlerFunc(s.handleDNS)

	udpStarted := make(chan struct{})
	tcpStarted := make(chan struct{})

	s.udpServer = &dns.Server{
		PacketConn:        pc,
		Handler:           handler,
		ReadTimeout:       s.requestTimeout,
		WriteTimeout:      s.requestTimeout,
		NotifyStartedFunc: func() { close(udpStarted) },
	}
	s.tcpServer = &dns.Server{
		Listener:          ln,
		Handler:           handler,
		ReadTimeout:       s.requestTimeout,
		WriteTimeout:      s.requestTimeout,
		MaxTCPQueries:     defaultMaxTCPQueries,
		NotifyStartedFunc: func() { close(tcpStarted) },
	}

	s.actualAddr = pc.LocalAddr().String()
	s.running = true
	s.udpRunning = true
	s.tcpRunning = true

	go func() {
		if err := s.udpServer.ActivateAndServe(); err != nil {
			s.logger.Debug("udp dns server stopped", "err", err)
		}
		s.mu.Lock()
		s.udpRunning = false
		s.mu.Unlock()
	}()

	go func() {
		if err := s.tcpServer.ActivateAndServe(); err != nil {
			s.logger.Debug("tcp dns server stopped", "err", err)
		}
		s.mu.Lock()
		s.tcpRunning = false
		s.mu.Unlock()
	}()

	select {
	case <-udpStarted:
	case <-ctx.Done():
		_ = s.shutdownLocked(context.Background())
		return ctx.Err()
	}

	select {
	case <-tcpStarted:
	case <-ctx.Done():
		_ = s.shutdownLocked(context.Background())
		return ctx.Err()
	}

	return nil
}

// Shutdown gracefully stops both UDP and TCP DNS listeners.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shutdownLocked(ctx)
}

func (s *Server) shutdownLocked(ctx context.Context) error {
	if !s.running {
		return nil
	}

	var errs []error
	if s.udpServer != nil {
		if err := s.udpServer.ShutdownContext(ctx); err != nil {
			errs = append(errs, fmt.Errorf("udp shutdown: %w", err))
		}
	}
	if s.tcpServer != nil {
		if err := s.tcpServer.ShutdownContext(ctx); err != nil {
			errs = append(errs, fmt.Errorf("tcp shutdown: %w", err))
		}
	}

	s.running = false
	s.udpRunning = false
	s.tcpRunning = false
	return errors.Join(errs...)
}

// Addr returns the bound listener address (useful when started with port 0).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.actualAddr != "" {
		return s.actualAddr
	}
	return s.listenAddr
}

// Status returns a snapshot of the server's runtime status and query statistics.
func (s *Server) Status() Status {
	s.mu.Lock()
	running := s.running
	udp := s.udpRunning
	tcp := s.tcpRunning
	addr := s.actualAddr
	if addr == "" {
		addr = s.listenAddr
	}
	s.mu.Unlock()

	return Status{
		Running:    running,
		UDPRunning: udp,
		TCPRunning: tcp,
		ListenAddr: addr,
		Domain:     s.domain,
		TTL:        s.ttl,
		Stats: QueryStats{
			TotalQueries:         s.totalQueries.Load(),
			ARecordHits:          s.aRecordHits.Load(),
			NXDomainCount:        s.nxdomainCount.Load(),
			UnsupportedTypeCount: s.unsupportedType.Load(),
			ErrorCount:           s.errorCount.Load(),
		},
	}
}

func (s *Server) handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	s.totalQueries.Add(1)

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		s.errorCount.Add(1)
		if r != nil {
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.RecursionAvailable = false
			resp.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(resp)
		}
		return
	}

	resp := new(dns.Msg)
	if r == nil || len(r.Question) != 1 {
		s.errorCount.Add(1)
		if r != nil {
			resp.SetReply(r)
		}
		resp.RecursionAvailable = false
		resp.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(resp)
		return
	}

	resp.SetReply(r)
	resp.Authoritative = true
	resp.RecursionAvailable = false

	q := r.Question[0]
	m, found, valid := s.lookupQuestion(q.Name)
	if !valid {
		s.errorCount.Add(1)
		resp.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(resp)
		return
	}

	if !found {
		s.nxdomainCount.Add(1)
		resp.Rcode = dns.RcodeNameError // NXDOMAIN
		_ = w.WriteMsg(resp)
		return
	}

	if q.Qtype != dns.TypeA {
		// Hostname exists, but requested RR type (e.g. AAAA, MX, TXT) is unsupported -> NODATA.
		s.unsupportedType.Add(1)
		resp.Rcode = dns.RcodeSuccess
		_ = w.WriteMsg(resp)
		return
	}

	ip4 := m.IP.As4()
	rr := &dns.A{
		Hdr: dns.RR_Header{
			Name:   q.Name,
			Rrtype: dns.TypeA,
			Class:  dns.ClassINET,
			Ttl:    s.ttl,
		},
		A: net.IPv4(ip4[0], ip4[1], ip4[2], ip4[3]),
	}
	resp.Answer = append(resp.Answer, rr)
	s.aRecordHits.Add(1)

	if err := w.WriteMsg(resp); err != nil {
		s.errorCount.Add(1)
	}
}

// lookupQuestion normalizes qname and resolves it against the registry under s.domain.
func (s *Server) lookupQuestion(qname string) (machine.Machine, bool, bool) {
	norm, err := registry.NormalizeHostname(qname)
	if err != nil {
		return machine.Machine{}, false, false
	}

	suffix := "." + s.domain
	if !strings.HasSuffix(norm, suffix) {
		return machine.Machine{}, false, true
	}

	short := strings.TrimSuffix(norm, suffix)
	if short == "" {
		return machine.Machine{}, false, true
	}

	if m, err := s.reg.GetByHostname(short); err == nil {
		return m, true, true
	}
	if m, err := s.reg.GetByHostname(norm); err == nil {
		return m, true, true
	}
	return machine.Machine{}, false, true
}

// HandleQueryForTest exposes DNS message handling for unit testing and benchmarks
// without requiring a network socket when desired.
func (s *Server) HandleQueryForTest(w dns.ResponseWriter, r *dns.Msg) {
	s.handleDNS(w, r)
}

// ShutdownTimeout is a convenience helper for graceful shutdown with a bounded deadline.
func (s *Server) ShutdownWithTimeout(d time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return s.Shutdown(ctx)
}
