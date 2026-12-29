package persistence

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/allocator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/machine"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/registry"
)

func newTestReg(t *testing.T) *registry.Registry {
	t.Helper()
	alloc, err := allocator.NewAllocatorWithPrefix("10.10.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.NewRegistry(alloc)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func TestSaveLoadAndRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "machines.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	reg1 := newTestReg(t)
	m1, err := reg1.Register("m1", "desktop")
	if err != nil {
		t.Fatal(err)
	}
	m2, err := reg1.Register("m2", "server")
	if err != nil {
		t.Fatal(err)
	}
	if err := reg1.UpdateStatus("m2", machine.StatusDisconnected); err != nil {
		t.Fatal(err)
	}

	if err := store.Save(reg1); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected file permissions 0600, got %04o", perm)
	}

	// Restore into a fresh registry + allocator.
	reg2 := newTestReg(t)
	count, err := store.LoadAndRestore(reg2)
	if err != nil {
		t.Fatalf("LoadAndRestore failed: %v", err)
	}
	if count != 2 || reg2.Count() != 2 {
		t.Fatalf("expected 2 restored machines, got count=%d reg=%d", count, reg2.Count())
	}

	got1, err := reg2.GetByHostname("desktop")
	if err != nil || got1.IP != m1.IP {
		t.Fatalf("restored m1 mismatch: %+v, err=%v", got1, err)
	}
	got2, err := reg2.GetByIP(m2.IP)
	if err != nil || got2.Status != machine.StatusDisconnected {
		t.Fatalf("restored m2 mismatch: %+v, err=%v", got2, err)
	}

	// New allocation in reg2 must not reuse restored IPs.
	m3, err := reg2.Register("m3", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if m3.IP == m1.IP || m3.IP == m2.IP {
		t.Fatalf("allocator reused restored IP: %s", m3.IP)
	}
}

func TestMissingAndCorruptStateFiles(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "missing.json"))
	if err != nil {
		t.Fatal(err)
	}

	reg := newTestReg(t)
	count, err := store.LoadAndRestore(reg)
	if err != nil || count != 0 {
		t.Fatalf("expected missing file to return 0, nil; got %d, %v", count, err)
	}

	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte(`{not-json`), 0600); err != nil {
		t.Fatal(err)
	}
	corruptStore, _ := NewStore(corruptPath)
	if _, err := corruptStore.LoadAndRestore(reg); err == nil {
		t.Fatal("expected error for corrupt JSON")
	}

	// Duplicate ID/IP/invalid IP in state file must fail cleanly.
	dupPath := filepath.Join(dir, "dup.json")
	dupData := `{
		"version": 1,
		"machines": [
			{"id": "m1", "hostname": "a", "ip": "10.10.0.2", "status": "connected"},
			{"id": "m1", "hostname": "b", "ip": "10.10.0.3", "status": "connected"}
		]
	}`
	if err := os.WriteFile(dupPath, []byte(dupData), 0600); err != nil {
		t.Fatal(err)
	}
	dupStore, _ := NewStore(dupPath)
	if _, err := dupStore.LoadAndRestore(newTestReg(t)); err == nil {
		t.Fatal("expected error for duplicate IDs in state file")
	}

	badIPPath := filepath.Join(dir, "badip.json")
	badIPData := `{
		"version": 1,
		"machines": [
			{"id": "m1", "hostname": "a", "ip": "192.168.1.5", "status": "connected"}
		]
	}`
	if err := os.WriteFile(badIPPath, []byte(badIPData), 0600); err != nil {
		t.Fatal(err)
	}
	badIPStore, _ := NewStore(badIPPath)
	if _, err := badIPStore.LoadAndRestore(newTestReg(t)); err == nil {
		t.Fatal("expected error for out-of-subnet IP in state file")
	}
}

func TestSaveMachinesNilAndAtomicNoTempLeftover(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "machines.json")
	store, _ := NewStore(path)

	if err := store.SaveMachines(nil); err != nil {
		t.Fatalf("SaveMachines(nil) failed: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "machines.json" {
		t.Fatalf("unexpected files left in dir: %+v", entries)
	}
}

func BenchmarkPersistenceSave(b *testing.B) {
	dir := b.TempDir()
	store, _ := NewStore(filepath.Join(dir, "machines.json"))
	machines := make([]machine.Machine, 100)
	for i := range 100 {
		machines[i] = machine.Machine{
			ID:       fmt.Sprintf("m-%03d", i),
			Hostname: fmt.Sprintf("host-%03d", i),
			IP:       netip.MustParseAddr(fmt.Sprintf("10.10.0.%d", (i%250)+2)),
			Status:   machine.StatusConnected,
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := store.SaveMachines(machines); err != nil {
			b.Fatal(err)
		}
	}
}
