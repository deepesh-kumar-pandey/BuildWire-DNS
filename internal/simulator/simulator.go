package simulator

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/allocator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/machine"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/registry"
)

// Step records a single application-level simulation action and outcome.
type Step struct {
	Action  string
	Details string
}

// Simulator models BuildWire-DNS machine lifecycle, IP allocation, hostname
// lookup, and logical connectivity eligibility without touching OS networking
// or WireGuard interfaces.
type Simulator struct {
	domain string
	reg    *registry.Registry
	steps  []Step
}

// NewSimulator creates a Simulator for the given CIDR subnet and DNS domain.
func NewSimulator(subnet, domain string) (*Simulator, error) {
	alloc, err := allocator.NewAllocatorWithPrefix(subnet)
	if err != nil {
		return nil, err
	}
	reg, err := registry.NewRegistry(alloc)
	if err != nil {
		return nil, err
	}
	cleanDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if cleanDomain == "" {
		cleanDomain = "wiredns"
	}
	return &Simulator{
		domain: cleanDomain,
		reg:    reg,
	}, nil
}

// Registry returns the simulator's isolated registry.
func (s *Simulator) Registry() *registry.Registry {
	return s.reg
}

// Domain returns the configured simulation DNS domain.
func (s *Simulator) Domain() string {
	return s.domain
}

// Steps returns a copy of all recorded simulation steps.
func (s *Simulator) Steps() []Step {
	out := make([]Step, len(s.steps))
	copy(out, s.steps)
	return out
}

// RegisterMachine creates and registers a simulated machine and allocates its IP.
func (s *Simulator) RegisterMachine(id, hostname string) (machine.Machine, error) {
	m, err := s.reg.Register(id, hostname)
	if err != nil {
		return machine.Machine{}, err
	}
	s.steps = append(s.steps, Step{
		Action:  "register",
		Details: fmt.Sprintf("registered %s (%s.%s) -> %s", m.ID, m.Hostname, s.domain, m.IP),
	})
	return m, nil
}

// LookupHostname resolves a hostname (short or FQDN under the simulation domain).
func (s *Simulator) LookupHostname(hostname string) (netip.Addr, error) {
	norm, err := registry.NormalizeHostname(hostname)
	if err != nil {
		return netip.Addr{}, err
	}
	suffix := "." + s.domain
	short := strings.TrimSuffix(norm, suffix)

	m, err := s.reg.GetByHostname(short)
	if err != nil {
		m, err = s.reg.GetByHostname(norm)
		if err != nil {
			return netip.Addr{}, err
		}
	}
	s.steps = append(s.steps, Step{
		Action:  "lookup",
		Details: fmt.Sprintf("resolved %s.%s -> %s (status=%s)", m.Hostname, s.domain, m.IP, m.Status),
	})
	return m.IP, nil
}

// Disconnect marks a simulated machine as disconnected.
func (s *Simulator) Disconnect(id string) error {
	if err := s.reg.UpdateStatus(id, machine.StatusDisconnected); err != nil {
		return err
	}
	s.steps = append(s.steps, Step{
		Action:  "disconnect",
		Details: fmt.Sprintf("machine %s marked disconnected", id),
	})
	return nil
}

// Reconnect marks a simulated machine as connected.
func (s *Simulator) Reconnect(id string) error {
	if err := s.reg.UpdateStatus(id, machine.StatusConnected); err != nil {
		return err
	}
	s.steps = append(s.steps, Step{
		Action:  "reconnect",
		Details: fmt.Sprintf("machine %s marked connected", id),
	})
	return nil
}

// Deregister removes a simulated machine and releases its IP.
func (s *Simulator) Deregister(id string) error {
	if err := s.reg.Deregister(id); err != nil {
		return err
	}
	s.steps = append(s.steps, Step{
		Action:  "deregister",
		Details: fmt.Sprintf("machine %s deregistered and IP released", id),
	})
	return nil
}

// CheckConnectivityEligibility checks whether two registered machines are both
// connected and therefore logically eligible to communicate.
func (s *Simulator) CheckConnectivityEligibility(fromID, toID string) (bool, string, error) {
	src, err := s.reg.GetByID(fromID)
	if err != nil {
		return false, "", err
	}
	dst, err := s.reg.GetByID(toID)
	if err != nil {
		return false, "", err
	}

	eligible := src.Status == machine.StatusConnected && dst.Status == machine.StatusConnected
	reason := fmt.Sprintf("%s (%s) -> %s (%s): eligible=%v", src.Hostname, src.Status, dst.Hostname, dst.Status, eligible)
	s.steps = append(s.steps, Step{
		Action:  "connectivity_check",
		Details: reason,
	})
	return eligible, reason, nil
}

// RunDefaultScenario executes the standard demonstration flow:
// register desktop & server, resolve desktop.wiredns, test disconnect/reconnect,
// and check logical connectivity eligibility.
func (s *Simulator) RunDefaultScenario() error {
	if _, err := s.RegisterMachine("sim-desktop", "desktop"); err != nil {
		return err
	}
	if _, err := s.RegisterMachine("sim-server", "server"); err != nil {
		return err
	}
	if _, err := s.RegisterMachine("sim-laptop", "laptop"); err != nil {
		return err
	}
	if _, err := s.LookupHostname("desktop." + s.domain); err != nil {
		return err
	}
	if _, _, err := s.CheckConnectivityEligibility("sim-desktop", "sim-server"); err != nil {
		return err
	}
	if err := s.Disconnect("sim-server"); err != nil {
		return err
	}
	if _, _, err := s.CheckConnectivityEligibility("sim-desktop", "sim-server"); err != nil {
		return err
	}
	if err := s.Reconnect("sim-server"); err != nil {
		return err
	}
	if _, _, err := s.CheckConnectivityEligibility("sim-desktop", "sim-server"); err != nil {
		return err
	}
	return nil
}
