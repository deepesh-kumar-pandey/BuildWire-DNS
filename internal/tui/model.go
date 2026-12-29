package tui

import (
	"context"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/allocator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/config"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/dnsserver"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/machine"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/registry"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/simulator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/wireguard"
)

// View identifies the active TUI screen.
type View int

const (
	ViewOverview View = iota
	ViewMachines
	ViewMachineDetails
	ViewDNS
	ViewEvents
	ViewHelp
	viewCount
)

func (v View) String() string {
	switch v {
	case ViewOverview:
		return "Overview"
	case ViewMachines:
		return "Machines"
	case ViewMachineDetails:
		return "Machine Details"
	case ViewDNS:
		return "DNS"
	case ViewEvents:
		return "Events"
	case ViewHelp:
		return "Help"
	default:
		return "Unknown"
	}
}

// Dependencies supplies live application services to the TUI without duplicating state.
type Dependencies struct {
	Version         string
	Config          config.Config
	Registry        *registry.Registry
	DNSServer       *dnsserver.Server
	WGInspector     *wireguard.Inspector
	Simulator       *simulator.Simulator
	Events          *EventLog
	RefreshInterval time.Duration
	StartSimulated  bool
}

// Snapshot holds a point-in-time read-only view fetched asynchronously from services.
type Snapshot struct {
	RefreshedAt time.Time
	Simulated   bool
	Machines    []machine.Machine
	AllocStats  allocator.Stats
	DNSStatus   *dnsserver.Status
	WGStatus    *wireguard.InterfaceStatus
	WGError     string
	Events      []Event
	Err         string
}

type snapshotMsg struct {
	snap Snapshot
}

type tickMsg time.Time

// Model implements tea.Model for the BuildWire-DNS terminal dashboard.
type Model struct {
	deps            Dependencies
	activeView      View
	prevView        View
	simulatedMode   bool
	snapshot        Snapshot
	selectedMachine int
	eventOffset     int
	width           int
	height          int
	quitting        bool
	lastError       string
}

// NewModel creates an initialized TUI Model.
func NewModel(deps Dependencies) Model {
	if deps.Version == "" {
		deps.Version = "0.1.0-dev"
	}
	if deps.RefreshInterval <= 0 {
		deps.RefreshInterval = 2 * time.Second
	}
	if deps.Events == nil {
		deps.Events = NewEventLog(100)
	}

	m := Model{
		deps:          deps,
		activeView:    ViewOverview,
		prevView:      ViewOverview,
		simulatedMode: deps.StartSimulated && deps.Simulator != nil,
		width:         100,
		height:        30,
	}
	m.snapshot = m.collectSnapshot(context.Background())
	return m
}

// Init starts the initial async refresh and periodic tick.
func (m Model) Init() tea.Cmd {
	return tea.Batch(m.refreshCmd(), m.tickCmd())
}

// Update handles keyboard navigation, window resizing, and async refresh messages.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tickMsg:
		if m.quitting {
			return m, nil
		}
		return m, tea.Batch(m.refreshCmd(), m.tickCmd())

	case snapshotMsg:
		m.snapshot = msg.snap
		m.lastError = msg.snap.Err
		if len(m.snapshot.Machines) == 0 {
			m.selectedMachine = 0
		} else if m.selectedMachine >= len(m.snapshot.Machines) {
			m.selectedMachine = len(m.snapshot.Machines) - 1
		}
		maxEvOffset := max(0, len(m.snapshot.Events)-1)
		if m.eventOffset > maxEvOffset {
			m.eventOffset = maxEvOffset
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "ctrl+c":
		m.quitting = true
		return m, tea.Quit

	case "?":
		if m.activeView == ViewHelp {
			m.activeView = m.prevView
		} else {
			m.prevView = m.activeView
			m.activeView = ViewHelp
		}
		return m, nil

	case "esc":
		m.activeView = ViewOverview
		return m, nil

	case "tab":
		m.activeView = (m.activeView + 1) % viewCount
		return m, nil

	case "shift+tab":
		m.activeView = (m.activeView - 1 + viewCount) % viewCount
		return m, nil

	case "1":
		m.activeView = ViewOverview
		return m, nil
	case "2":
		m.activeView = ViewMachines
		return m, nil
	case "3":
		m.activeView = ViewMachineDetails
		return m, nil
	case "4":
		m.activeView = ViewDNS
		return m, nil
	case "5":
		m.activeView = ViewEvents
		return m, nil
	case "6":
		m.activeView = ViewHelp
		return m, nil

	case "r":
		return m, m.refreshCmd()

	case "s":
		if m.deps.Simulator != nil {
			m.simulatedMode = !m.simulatedMode
			m.selectedMachine = 0
			mode := "live registry"
			if m.simulatedMode {
				mode = "simulated mode"
			}
			m.deps.Events.Add(LevelInfo, "tui", "switched to "+mode)
			return m, m.refreshCmd()
		}
		return m, nil

	case "up", "k":
		if m.activeView == ViewEvents {
			if m.eventOffset > 0 {
				m.eventOffset--
			}
		} else if m.selectedMachine > 0 {
			m.selectedMachine--
		}
		return m, nil

	case "down", "j":
		if m.activeView == ViewEvents {
			if m.eventOffset+1 < len(m.snapshot.Events) {
				m.eventOffset++
			}
		} else if m.selectedMachine+1 < len(m.snapshot.Machines) {
			m.selectedMachine++
		}
		return m, nil

	case "enter":
		if (m.activeView == ViewOverview || m.activeView == ViewMachines) && len(m.snapshot.Machines) > 0 {
			m.activeView = ViewMachineDetails
		}
		return m, nil
	}
	return m, nil
}

func (m Model) tickCmd() tea.Cmd {
	return tea.Tick(m.deps.RefreshInterval, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (m Model) refreshCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return snapshotMsg{snap: m.collectSnapshot(ctx)}
	}
}

func (m Model) collectSnapshot(ctx context.Context) Snapshot {
	snap := Snapshot{
		RefreshedAt: time.Now().UTC(),
		Simulated:   m.simulatedMode && m.deps.Simulator != nil,
		Events:      m.deps.Events.Snapshot(),
	}

	if snap.Simulated {
		snap.Machines = m.deps.Simulator.Registry().List()
		snap.AllocStats = m.deps.Simulator.Registry().AllocatorStats()
	} else if m.deps.Registry != nil {
		snap.Machines = m.deps.Registry.List()
		snap.AllocStats = m.deps.Registry.AllocatorStats()
	} else {
		snap.Err = "registry service unavailable"
	}

	if m.deps.DNSServer != nil {
		st := m.deps.DNSServer.Status()
		snap.DNSStatus = &st
	}

	if m.deps.Config.WireGuard.Enabled && m.deps.WGInspector != nil && !snap.Simulated {
		wgSt, err := m.deps.WGInspector.Inspect(ctx, m.deps.Config.WireGuard.Interface)
		snap.WGStatus = &wgSt
		if err != nil {
			snap.WGError = err.Error()
		}
	}

	return snap
}
