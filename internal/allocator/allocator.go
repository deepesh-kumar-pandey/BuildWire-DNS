package allocator

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

var (
	// ErrInvalidPrefix is returned when the configured prefix is not a valid IPv4 CIDR.
	ErrInvalidPrefix = errors.New("invalid IPv4 subnet prefix")
	// ErrSubnetTooSmall is returned when a subnet has no usable host addresses.
	ErrSubnetTooSmall = errors.New("subnet has no usable host addresses")
	// ErrSubnetExhausted is returned when all usable addresses in the subnet are allocated.
	ErrSubnetExhausted = errors.New("subnet exhausted")
	// ErrAddressOutOfRange is returned when an address is outside the usable host range.
	ErrAddressOutOfRange = errors.New("address outside usable subnet range")
	// ErrAddressNotAllocated is returned when releasing an address that is not allocated.
	ErrAddressNotAllocated = errors.New("address is not currently allocated")
	// ErrAddressAlreadyAllocated is returned when reserving a specific address that is already in use.
	ErrAddressAlreadyAllocated = errors.New("address is already allocated")
)

const defaultSubnet = "10.10.0.0/24"

// Stats describes the current capacity and utilization of an Allocator.
type Stats struct {
	Subnet      netip.Prefix
	Total       uint64
	Allocated   uint64
	Available   uint64
	Utilization float64
}

// Allocator manages thread-safe private IPv4 address allocation within a single CIDR prefix.
type Allocator struct {
	subnet      netip.Prefix
	firstHost   uint32
	usableCount uint32
	nextOffset  uint32
	free        []uint32
	allocated   map[netip.Addr]struct{}
	mu          sync.Mutex
}

// NewAllocator creates an Allocator for the default development subnet (10.10.0.0/24).
func NewAllocator() (*Allocator, error) {
	return NewAllocatorWithPrefix(defaultSubnet)
}

// NewAllocatorWithPrefix creates an Allocator for the given IPv4 CIDR prefix string.
func NewAllocatorWithPrefix(cidr string) (*Allocator, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrefix, err)
	}
	return NewAllocatorFromPrefix(prefix)
}

// NewAllocatorFromPrefix creates an Allocator for the given netip.Prefix.
func NewAllocatorFromPrefix(prefix netip.Prefix) (*Allocator, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrefix, prefix)
	}

	masked := prefix.Masked()
	bits := masked.Bits()
	if bits == 32 {
		return nil, fmt.Errorf("%w: /32 has no allocatable host pool", ErrSubnetTooSmall)
	}

	netIP := ipv4ToUint32(masked.Addr())

	var firstHost uint32
	var usableCount uint32

	if bits == 31 {
		// RFC 3021 point-to-point link: both addresses are usable.
		firstHost = netIP
		usableCount = 2
	} else {
		firstHost = netIP + 1
		usableCount = ^uint32(0)>>bits - 1
	}

	if usableCount == 0 {
		return nil, ErrSubnetTooSmall
	}

	return &Allocator{
		subnet:      masked,
		firstHost:   firstHost,
		usableCount: usableCount,
		allocated:   make(map[netip.Addr]struct{}),
	}, nil
}

// Allocate reserves and returns the next available IPv4 address from the subnet.
func (a *Allocator) Allocate() (netip.Addr, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	for len(a.free) > 0 {
		idx := a.free[len(a.free)-1]
		a.free = a.free[:len(a.free)-1]
		addr := uint32ToIPv4(a.firstHost + idx)
		if _, exists := a.allocated[addr]; !exists {
			a.allocated[addr] = struct{}{}
			return addr, nil
		}
	}

	for a.nextOffset < a.usableCount {
		idx := a.nextOffset
		a.nextOffset++
		addr := uint32ToIPv4(a.firstHost + idx)
		if _, exists := a.allocated[addr]; !exists {
			a.allocated[addr] = struct{}{}
			return addr, nil
		}
	}

	return netip.Addr{}, ErrSubnetExhausted
}

// AllocateSpecific reserves a specific IPv4 address, typically during state recovery.
func (a *Allocator) AllocateSpecific(addr netip.Addr) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	offset, err := a.usableOffset(addr)
	if err != nil {
		return err
	}
	if _, exists := a.allocated[addr]; exists {
		return fmt.Errorf("%w: %s", ErrAddressAlreadyAllocated, addr)
	}
	a.allocated[addr] = struct{}{}
	if offset == a.nextOffset {
		a.nextOffset++
	}
	return nil
}

// Release frees a previously allocated IPv4 address so it may be reused.
func (a *Allocator) Release(addr netip.Addr) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	offset, err := a.usableOffset(addr)
	if err != nil {
		return err
	}
	if _, exists := a.allocated[addr]; !exists {
		return fmt.Errorf("%w: %s", ErrAddressNotAllocated, addr)
	}

	delete(a.allocated, addr)
	a.free = append(a.free, offset)
	return nil
}

// IsAllocated reports whether addr is currently allocated.
func (a *Allocator) IsAllocated(addr netip.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, exists := a.allocated[addr]
	return exists
}

// Subnet returns the canonical masked CIDR prefix managed by the allocator.
func (a *Allocator) Subnet() netip.Prefix {
	return a.subnet
}

// Stats returns a snapshot of the allocator's capacity and utilization.
func (a *Allocator) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()

	allocated := uint64(len(a.allocated))
	total := uint64(a.usableCount)
	available := total - allocated
	var util float64
	if total > 0 {
		util = (float64(allocated) / float64(total)) * 100.0
	}

	return Stats{
		Subnet:      a.subnet,
		Total:       total,
		Allocated:   allocated,
		Available:   available,
		Utilization: util,
	}
}

func (a *Allocator) usableOffset(addr netip.Addr) (uint32, error) {
	if !addr.IsValid() || !addr.Is4() || !a.subnet.Contains(addr) {
		return 0, fmt.Errorf("%w: %v", ErrAddressOutOfRange, addr)
	}

	val := ipv4ToUint32(addr)
	if val < a.firstHost {
		return 0, fmt.Errorf("%w: %s is network address", ErrAddressOutOfRange, addr)
	}

	offset := val - a.firstHost
	if offset >= a.usableCount {
		return 0, fmt.Errorf("%w: %s is broadcast address", ErrAddressOutOfRange, addr)
	}
	return offset, nil
}

func ipv4ToUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
