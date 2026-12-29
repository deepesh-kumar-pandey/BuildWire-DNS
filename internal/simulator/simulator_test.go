package simulator

import (
	"testing"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/machine"
)

func TestSimulatorLifecycle(t *testing.T) {
	sim, err := NewSimulator("10.10.0.0/24", "wiredns")
	if err != nil {
		t.Fatalf("NewSimulator failed: %v", err)
	}

	desktop, err := sim.RegisterMachine("m1", "desktop")
	if err != nil {
		t.Fatalf("RegisterMachine desktop failed: %v", err)
	}
	server, err := sim.RegisterMachine("m2", "server")
	if err != nil {
		t.Fatalf("RegisterMachine server failed: %v", err)
	}
	if desktop.IP == server.IP {
		t.Fatalf("expected distinct IPs, got %s", desktop.IP)
	}

	resolved, err := sim.LookupHostname("desktop.wiredns")
	if err != nil {
		t.Fatalf("LookupHostname failed: %v", err)
	}
	if resolved != desktop.IP {
		t.Fatalf("expected %s, got %s", desktop.IP, resolved)
	}

	eligible, _, err := sim.CheckConnectivityEligibility("m1", "m2")
	if err != nil || !eligible {
		t.Fatalf("expected eligible=true, got %v (err=%v)", eligible, err)
	}

	if err := sim.Disconnect("m2"); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}
	got, _ := sim.Registry().GetByID("m2")
	if got.Status != machine.StatusDisconnected {
		t.Fatalf("expected disconnected, got %s", got.Status)
	}

	eligible, _, err = sim.CheckConnectivityEligibility("m1", "m2")
	if err != nil || eligible {
		t.Fatalf("expected eligible=false when disconnected, got %v (err=%v)", eligible, err)
	}

	if err := sim.Reconnect("m2"); err != nil {
		t.Fatalf("Reconnect failed: %v", err)
	}
	eligible, _, err = sim.CheckConnectivityEligibility("m1", "m2")
	if err != nil || !eligible {
		t.Fatalf("expected eligible=true after reconnect, got %v (err=%v)", eligible, err)
	}

	if err := sim.Deregister("m1"); err != nil {
		t.Fatalf("Deregister failed: %v", err)
	}
	if _, err := sim.LookupHostname("desktop.wiredns"); err == nil {
		t.Fatal("expected lookup error after deregister")
	}
}

func TestRunDefaultScenario(t *testing.T) {
	sim, err := NewSimulator("10.10.0.0/24", "wiredns")
	if err != nil {
		t.Fatalf("NewSimulator failed: %v", err)
	}
	if err := sim.RunDefaultScenario(); err != nil {
		t.Fatalf("RunDefaultScenario failed: %v", err)
	}
	if sim.Registry().Count() != 3 {
		t.Fatalf("expected 3 simulated machines, got %d", sim.Registry().Count())
	}
	if len(sim.Steps()) == 0 {
		t.Fatal("expected recorded simulation steps")
	}
}
