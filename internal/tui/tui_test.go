package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/allocator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/config"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/dnsserver"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/registry"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/simulator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/wireguard"
)

func newTestDeps(t *testing.T, withMachines int) Dependencies {
	t.Helper()
	alloc, err := allocator.NewAllocatorWithPrefix("10.10.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.NewRegistry(alloc)
	if err != nil {
		t.Fatal(err)
	}
	for i := range withMachines {
		if _, err := reg.Register(fmt.Sprintf("m-%02d", i), fmt.Sprintf("node-%02d", i)); err != nil {
			t.Fatal(err)
		}
	}

	sim, err := simulator.NewSimulator("10.10.0.0/24", "wiredns")
	if err != nil {
		t.Fatal(err)
	}
	_ = sim.RunDefaultScenario()

	ev := NewEventLog(5)
	ev.Add(LevelInfo, "test", "initialized")

	return Dependencies{
		Version:         "0.1.0-test",
		Config:          config.DefaultConfig(),
		Registry:        reg,
		Simulator:       sim,
		Events:          ev,
		RefreshInterval: time.Second,
	}
}

func TestInitialModelAndEmptyList(t *testing.T) {
	m := NewModel(newTestDeps(t, 0))
	if m.activeView != ViewOverview {
		t.Fatalf("expected initial view Overview, got %v", m.activeView)
	}
	out := m.View()
	if !strings.Contains(out, "BuildWire-DNS v0.1.0-test") {
		t.Fatalf("header missing version: %s", out)
	}
	if !strings.Contains(out, "No machines registered.") {
		t.Fatalf("expected empty machine state in view: %s", out)
	}
}

func TestNavigationAndMachineSelection(t *testing.T) {
	m := NewModel(newTestDeps(t, 25))

	// Tab to Machines view
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = updated.(Model)
	if m.activeView != ViewMachines {
		t.Fatalf("expected ViewMachines, got %v", m.activeView)
	}

	// Navigate down twice
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = updated.(Model)
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = updated.(Model)
	if m.selectedMachine != 2 {
		t.Fatalf("expected selectedMachine=2, got %d", m.selectedMachine)
	}

	// Enter -> Machine Details
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(Model)
	if m.activeView != ViewMachineDetails {
		t.Fatalf("expected ViewMachineDetails, got %v", m.activeView)
	}
	if !strings.Contains(m.View(), "node-02") {
		t.Fatalf("expected node-02 in details view")
	}

	// '?' -> Help -> '?' back
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	m = updated.(Model)
	if m.activeView != ViewHelp {
		t.Fatalf("expected ViewHelp, got %v", m.activeView)
	}
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	m = updated.(Model)
	if m.activeView != ViewMachineDetails {
		t.Fatalf("expected return to ViewMachineDetails, got %v", m.activeView)
	}

	// Esc -> Overview
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = updated.(Model)
	if m.activeView != ViewOverview {
		t.Fatalf("expected ViewOverview on Esc, got %v", m.activeView)
	}
}

func TestResizeAndLongMachineList(t *testing.T) {
	m := NewModel(newTestDeps(t, 40))
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 70, Height: 18})
	m = updated.(Model)
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	m = updated.(Model)

	view := m.View()
	if !strings.Contains(view, "Registered Machines (40)") {
		t.Fatalf("expected 40 machines in view")
	}
	if !strings.Contains(view, "Showing 1-") {
		t.Fatalf("expected scroll indicator for long list")
	}
}

func TestMissingDNSAndWireGuardUnavailable(t *testing.T) {
	deps := newTestDeps(t, 1)
	deps.Config.WireGuard.Enabled = true
	deps.WGInspector = wireguard.NewInspectorWithRunner(
		nil,
		func(file string) (string, error) { return "", errors.New("not found") },
	)

	m := NewModel(deps)
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	m = updated.(Model)
	if !strings.Contains(m.View(), "DNS service is not attached or unavailable.") {
		t.Fatalf("expected honest DNS unavailable message")
	}

	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
	m = updated.(Model)
	if !strings.Contains(m.View(), "WireGuard unavailable") {
		t.Fatalf("expected honest WireGuard unavailable message, got:\n%s", m.View())
	}
}

func TestRefreshAndLiveDNSStatus(t *testing.T) {
	deps := newTestDeps(t, 1)
	srv, err := dnsserver.New(deps.Registry, dnsserver.Options{
		ListenAddress: "127.0.0.1:0",
		Domain:        "wiredns",
		TTL:           60,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.ShutdownWithTimeout(time.Second) }()

	deps.DNSServer = srv
	m := NewModel(deps)

	// Register another machine and trigger 'r' refresh.
	_, _ = deps.Registry.Register("m-new", "freshhost")
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	m = updated.(Model)
	if cmd == nil {
		t.Fatal("expected refresh command")
	}
	msg := cmd()
	updated, _ = m.Update(msg)
	m = updated.(Model)

	if len(m.snapshot.Machines) != 2 {
		t.Fatalf("expected 2 machines after refresh, got %d", len(m.snapshot.Machines))
	}
	if m.snapshot.DNSStatus == nil || !m.snapshot.DNSStatus.Running {
		t.Fatalf("expected running DNS status")
	}
}

func TestEventLogBoundedAndSimulationToggleAndQuit(t *testing.T) {
	deps := newTestDeps(t, 1)
	for i := range 10 {
		deps.Events.Add(LevelInfo, "test", fmt.Sprintf("event-%d", i))
	}
	if len(deps.Events.Snapshot()) != 5 {
		t.Fatalf("expected bounded event log size 5, got %d", len(deps.Events.Snapshot()))
	}

	m := NewModel(deps)
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = updated.(Model)
	if !m.simulatedMode || cmd == nil {
		t.Fatal("expected simulatedMode=true and refresh cmd")
	}
	updated, _ = m.Update(cmd())
	m = updated.(Model)
	if !strings.Contains(m.View(), "SIMULATED MODE") {
		t.Fatalf("expected simulated mode banner")
	}

	updated, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	m = updated.(Model)
	if !m.quitting || cmd == nil {
		t.Fatal("expected quitting=true and tea.Quit cmd")
	}
}
