package registry

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/allocator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/machine"
)

var (
	// ErrNilAllocator is returned when constructing a Registry without an Allocator.
	ErrNilAllocator = errors.New("allocator must not be nil")
	// ErrInvalidHostname is returned when a hostname fails normalization or label validation.
	ErrInvalidHostname = errors.New("invalid hostname")
	// ErrDuplicateID is returned when a machine ID is already registered.
	ErrDuplicateID = errors.New("machine ID already registered")
	// ErrDuplicateHostname is returned when a hostname is already registered.
	ErrDuplicateHostname = errors.New("hostname already registered")
	// ErrDuplicateIP is returned when an IP address is already assigned to another machine.
	ErrDuplicateIP = errors.New("IP address already assigned")
	// ErrMachineNotFound is returned when a requested machine does not exist.
	ErrMachineNotFound = errors.New("machine not found")
)

// Registry is the concurrency-safe authoritative store for registered machines
// and their hostname/IP mappings.
type Registry struct {
	alloc      *allocator.Allocator
	byID       map[string]machine.Machine
	byHostname map[string]string
	byIP       map[netip.Addr]string
	mu         sync.RWMutex
}

// NewRegistry creates a Registry backed by the given IPv4 Allocator.
func NewRegistry(alloc *allocator.Allocator) (*Registry, error) {
	if alloc == nil {
		return nil, ErrNilAllocator
	}
	return &Registry{
		alloc:      alloc,
		byID:       make(map[string]machine.Machine),
		byHostname: make(map[string]string),
		byIP:       make(map[netip.Addr]string),
	}, nil
}

// NormalizeHostname trims whitespace, removes a trailing dot, lowercases, and
// validates RFC 1123 hostname labels.
func NormalizeHostname(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	h = strings.TrimSuffix(h, ".")
	h = strings.ToLower(h)

	if len(h) == 0 || len(h) > 253 {
		return "", fmt.Errorf("%w: length must be 1..253", ErrInvalidHostname)
	}

	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("%w: invalid label %q", ErrInvalidHostname, label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: label %q cannot start or end with hyphen", ErrInvalidHostname, label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlpha := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isAlpha && !isDigit && c != '-' {
				return "", fmt.Errorf("%w: invalid character %q in label %q", ErrInvalidHostname, c, label)
			}
		}
	}

	return h, nil
}

// Register atomically allocates a private IPv4 address and registers a new machine.
// If registration fails for any reason, any allocated IP is released.
func (r *Registry) Register(id, hostname string) (machine.Machine, error) {
	if err := machine.ValidateID(id); err != nil {
		return machine.Machine{}, err
	}
	normHost, err := NormalizeHostname(hostname)
	if err != nil {
		return machine.Machine{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.byID[id]; exists {
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrDuplicateID, id)
	}
	if _, exists := r.byHostname[normHost]; exists {
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrDuplicateHostname, normHost)
	}

	ip, err := r.alloc.Allocate()
	if err != nil {
		return machine.Machine{}, err
	}

	if _, exists := r.byIP[ip]; exists {
		_ = r.alloc.Release(ip)
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrDuplicateIP, ip)
	}

	m := machine.Machine{
		ID:        id,
		Hostname:  normHost,
		IP:        ip,
		Status:    machine.StatusConnected,
		CreatedAt: time.Now().UTC(),
	}
	if err := m.Validate(); err != nil {
		_ = r.alloc.Release(ip)
		return machine.Machine{}, err
	}

	r.byID[m.ID] = m
	r.byHostname[m.Hostname] = m.ID
	r.byIP[m.IP] = m.ID
	return m, nil
}

// RegisterExisting restores a previously persisted machine into the registry
// and reserves its IP address in the allocator atomically.
func (r *Registry) RegisterExisting(m machine.Machine) (machine.Machine, error) {
	m.ID = strings.TrimSpace(m.ID)
	normHost, err := NormalizeHostname(m.Hostname)
	if err != nil {
		return machine.Machine{}, err
	}
	m.Hostname = normHost

	if err := m.Validate(); err != nil {
		return machine.Machine{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.byID[m.ID]; exists {
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrDuplicateID, m.ID)
	}
	if _, exists := r.byHostname[m.Hostname]; exists {
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrDuplicateHostname, m.Hostname)
	}
	if _, exists := r.byIP[m.IP]; exists {
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrDuplicateIP, m.IP)
	}

	if err := r.alloc.AllocateSpecific(m.IP); err != nil {
		return machine.Machine{}, err
	}

	r.byID[m.ID] = m
	r.byHostname[m.Hostname] = m.ID
	r.byIP[m.IP] = m.ID
	return m, nil
}

// Deregister removes a machine from all registry indexes and releases its IP.
func (r *Registry) Deregister(id string) error {
	cleanID := strings.TrimSpace(id)

	r.mu.Lock()
	defer r.mu.Unlock()

	m, exists := r.byID[cleanID]
	if !exists {
		return fmt.Errorf("%w: %s", ErrMachineNotFound, cleanID)
	}

	delete(r.byID, m.ID)
	delete(r.byHostname, m.Hostname)
	delete(r.byIP, m.IP)

	if err := r.alloc.Release(m.IP); err != nil {
		return fmt.Errorf("deregistered %s but failed to release IP %s: %w", m.ID, m.IP, err)
	}
	return nil
}

// GetByID returns the machine with the given ID.
func (r *Registry) GetByID(id string) (machine.Machine, error) {
	cleanID := strings.TrimSpace(id)

	r.mu.RLock()
	defer r.mu.RUnlock()

	m, exists := r.byID[cleanID]
	if !exists {
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrMachineNotFound, cleanID)
	}
	return m, nil
}

// GetByHostname returns the machine registered under the given hostname.
func (r *Registry) GetByHostname(hostname string) (machine.Machine, error) {
	normHost, err := NormalizeHostname(hostname)
	if err != nil {
		return machine.Machine{}, err
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	id, exists := r.byHostname[normHost]
	if !exists {
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrMachineNotFound, normHost)
	}
	m, ok := r.byID[id]
	if !ok {
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrMachineNotFound, normHost)
	}
	return m, nil
}

// GetByIP returns the machine assigned the given IPv4 address.
func (r *Registry) GetByIP(ip netip.Addr) (machine.Machine, error) {
	if !ip.IsValid() || !ip.Is4() {
		return machine.Machine{}, machine.ErrInvalidIP
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	id, exists := r.byIP[ip]
	if !exists {
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrMachineNotFound, ip)
	}
	m, ok := r.byID[id]
	if !ok {
		return machine.Machine{}, fmt.Errorf("%w: %s", ErrMachineNotFound, ip)
	}
	return m, nil
}

// UpdateStatus updates the connection status of an existing machine.
func (r *Registry) UpdateStatus(id string, status machine.Status) error {
	if !status.IsValid() {
		return fmt.Errorf("%w: %q", machine.ErrInvalidStatus, status)
	}
	cleanID := strings.TrimSpace(id)

	r.mu.Lock()
	defer r.mu.Unlock()

	m, exists := r.byID[cleanID]
	if !exists {
		return fmt.Errorf("%w: %s", ErrMachineNotFound, cleanID)
	}
	m.Status = status
	r.byID[cleanID] = m
	return nil
}

// List returns a deterministic snapshot of all registered machines sorted by ID.
func (r *Registry) List() []machine.Machine {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]machine.Machine, 0, len(r.byID))
	for _, m := range r.byID {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// Count returns the number of registered machines.
func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byID)
}

// AllocatorStats returns a snapshot of the underlying IP allocator's capacity.
func (r *Registry) AllocatorStats() allocator.Stats {
	return r.alloc.Stats()
}
