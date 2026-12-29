package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/machine"
)

var (
	headerStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("15")).
			Background(lipgloss.Color("24")).
			Padding(0, 1)

	simBadgeStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("0")).
			Background(lipgloss.Color("214")).
			Padding(0, 1)

	tabActiveStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("15")).
			Background(lipgloss.Color("62")).
			Padding(0, 1)

	tabInactiveStyle = lipgloss.NewStyle().
				Foreground(lipgloss.Color("250")).
				Padding(0, 1)

	panelStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("240")).
			Padding(0, 1)

	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("39"))

	connectedStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("42"))

	disconnectedStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("196"))

	selectedRowStyle = lipgloss.NewStyle().
				Bold(true).
				Background(lipgloss.Color("237"))

	errorStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("196"))

	mutedStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("245"))
)

// View renders the current TUI screen.
func (m Model) View() string {
	if m.quitting {
		return "BuildWire-DNS TUI exited.\n"
	}

	w := m.width
	if w < 40 {
		w = 40
	}
	contentWidth := w - 2

	var b strings.Builder
	b.WriteString(m.renderHeader(contentWidth))
	b.WriteString("\n")
	b.WriteString(m.renderNavBar())
	b.WriteString("\n")

	if m.lastError != "" {
		b.WriteString(errorStyle.Render("ERROR: " + truncate(SanitizeTerminalText(m.lastError), contentWidth)))
		b.WriteString("\n")
	}

	switch m.activeView {
	case ViewOverview:
		b.WriteString(m.renderOverview(contentWidth))
	case ViewMachines:
		b.WriteString(m.renderMachines(contentWidth, max(6, m.height-10)))
	case ViewMachineDetails:
		b.WriteString(m.renderMachineDetails(contentWidth))
	case ViewDNS:
		b.WriteString(m.renderDNS(contentWidth))
	case ViewEvents:
		b.WriteString(m.renderEvents(contentWidth, max(6, m.height-10)))
	case ViewHelp:
		b.WriteString(m.renderHelp(contentWidth))
	}

	b.WriteString("\n")
	b.WriteString(m.renderFooter(contentWidth))
	return b.String()
}

func (m Model) renderHeader(width int) string {
	dnsState := "DNS:UNAVAILABLE"
	if m.snapshot.DNSStatus != nil {
		if m.snapshot.DNSStatus.Running {
			dnsState = "DNS:RUNNING"
		} else {
			dnsState = "DNS:STOPPED"
		}
	}

	appState := "STATE:READY"
	if m.snapshot.Err != "" {
		appState = "STATE:DEGRADED"
	}

	left := fmt.Sprintf("BuildWire-DNS v%s | %s | %s | View: %s",
		m.deps.Version, appState, dnsState, m.activeView.String())

	if m.snapshot.Simulated {
		badge := simBadgeStyle.Render("SIMULATED MODE (NO REAL TUNNELS/PACKETS)")
		return headerStyle.Render(truncate(left, max(20, width-45))) + " " + badge
	}
	return headerStyle.Width(width).Render(truncate(left, width-2))
}

func (m Model) renderNavBar() string {
	views := []View{ViewOverview, ViewMachines, ViewMachineDetails, ViewDNS, ViewEvents, ViewHelp}
	parts := make([]string, 0, len(views))
	for i, v := range views {
		label := fmt.Sprintf("%d:%s", i+1, v.String())
		if v == m.activeView {
			parts = append(parts, tabActiveStyle.Render(label))
		} else {
			parts = append(parts, tabInactiveStyle.Render(label))
		}
	}
	return strings.Join(parts, " ")
}

func (m Model) renderOverview(width int) string {
	var b strings.Builder

	// Network Overview panel
	stats := m.snapshot.AllocStats
	domain := m.deps.Config.Server.Domain
	listen := m.deps.Config.Server.ListenAddress
	if m.snapshot.DNSStatus != nil {
		domain = m.snapshot.DNSStatus.Domain
		listen = m.snapshot.DNSStatus.ListenAddr
	}

	netLines := []string{
		titleStyle.Render("Network Overview"),
		fmt.Sprintf("Subnet: %-18s  Usable IPs: %-6d  Allocated: %-6d  Available: %-6d  Utilization: %.1f%%",
			stats.Subnet.String(), stats.Total, stats.Allocated, stats.Available, stats.Utilization),
		fmt.Sprintf("DNS Domain: %-14s  Listen: %-22s  TTL: %ds  Mode: %s",
			domain, listen, m.deps.Config.Server.TTL, modeLabel(m.snapshot.Simulated)),
	}
	b.WriteString(panelStyle.Width(width).Render(strings.Join(netLines, "\n")))
	b.WriteString("\n")

	// Compact Machines panel
	b.WriteString(m.renderMachines(width, 6))
	b.WriteString("\n")

	// Compact DNS & Events summary
	dnsSummary := "DNS Service: unavailable"
	if st := m.snapshot.DNSStatus; st != nil {
		dnsSummary = fmt.Sprintf("DNS: running=%v (UDP=%v TCP=%v) | Queries=%d Hits=%d NXDOMAIN=%d",
			st.Running, st.UDPRunning, st.TCPRunning, st.Stats.TotalQueries, st.Stats.ARecordHits, st.Stats.NXDomainCount)
	}
	wgSummary := "WireGuard: disabled"
	if m.deps.Config.WireGuard.Enabled {
		if m.snapshot.WGError != "" {
			wgSummary = "WireGuard: unavailable (" + SanitizeTerminalText(m.snapshot.WGError) + ")"
		} else if m.snapshot.WGStatus != nil {
			wgSummary = fmt.Sprintf("WireGuard (%s): %d peers inspected", SanitizeTerminalText(m.snapshot.WGStatus.Interface), len(m.snapshot.WGStatus.Peers))
		}
	}

	svcLines := []string{
		titleStyle.Render("Service & Recent Events"),
		dnsSummary,
		wgSummary,
	}
	evLimit := min(3, len(m.snapshot.Events))
	for i := range evLimit {
		ev := m.snapshot.Events[i]
		svcLines = append(svcLines, fmt.Sprintf("  [%s] %-5s %s: %s",
			ev.Timestamp.Format("15:04:05"), ev.Level, SanitizeTerminalText(ev.Source), truncate(SanitizeTerminalText(ev.Message), max(20, width-32))))
	}
	b.WriteString(panelStyle.Width(width).Render(strings.Join(svcLines, "\n")))

	return b.String()
}

func (m Model) renderMachines(width, maxRows int) string {
	lines := []string{
		titleStyle.Render(fmt.Sprintf("Registered Machines (%d)", len(m.snapshot.Machines))),
	}

	if len(m.snapshot.Machines) == 0 {
		lines = append(lines, mutedStyle.Render("No machines registered."))
		return panelStyle.Width(width).Render(strings.Join(lines, "\n"))
	}

	hostW := max(12, min(28, width-56))
	header := fmt.Sprintf("  %-12s %-*s %-15s %-13s %-19s", "ID", hostW, "HOSTNAME", "PRIVATE IP", "STATUS", "CREATED (UTC)")
	lines = append(lines, mutedStyle.Render(truncate(header, width-4)))

	start := 0
	if m.selectedMachine >= maxRows {
		start = m.selectedMachine - maxRows + 1
	}
	end := min(len(m.snapshot.Machines), start+maxRows)

	for i := start; i < end; i++ {
		mach := m.snapshot.Machines[i]
		prefix := "  "
		if i == m.selectedMachine {
			prefix = "> "
		}
		statusStr := connectedStyle.Render("[CONNECTED]   ")
		if mach.Status == machine.StatusDisconnected {
			statusStr = disconnectedStyle.Render("[DISCONNECTED]")
		}
		created := "-"
		if !mach.CreatedAt.IsZero() {
			created = mach.CreatedAt.UTC().Format("2006-01-02 15:04:05")
		}
		row := fmt.Sprintf("%s%-12s %-*s %-15s %s %s",
			prefix,
			truncate(SanitizeTerminalText(mach.ID), 12),
			hostW, truncate(SanitizeTerminalText(mach.Hostname), hostW),
			mach.IP.String(),
			statusStr,
			created,
		)
		if i == m.selectedMachine {
			row = selectedRowStyle.Render(row)
		}
		lines = append(lines, row)
	}

	if len(m.snapshot.Machines) > maxRows {
		lines = append(lines, mutedStyle.Render(fmt.Sprintf("Showing %d-%d of %d (use ↑/↓ to scroll, Enter for details)",
			start+1, end, len(m.snapshot.Machines))))
	}

	return panelStyle.Width(width).Render(strings.Join(lines, "\n"))
}

func (m Model) renderMachineDetails(width int) string {
	lines := []string{titleStyle.Render("Machine Details")}
	if len(m.snapshot.Machines) == 0 || m.selectedMachine >= len(m.snapshot.Machines) {
		lines = append(lines, mutedStyle.Render("No machine selected."))
		return panelStyle.Width(width).Render(strings.Join(lines, "\n"))
	}

	mach := m.snapshot.Machines[m.selectedMachine]
	domain := m.deps.Config.Server.Domain
	if m.snapshot.DNSStatus != nil {
		domain = m.snapshot.DNSStatus.Domain
	}
	fqdn := mach.Hostname + "." + domain

	statusText := connectedStyle.Render("CONNECTED")
	if mach.Status == machine.StatusDisconnected {
		statusText = disconnectedStyle.Render("DISCONNECTED")
	}

	created := "unset"
	if !mach.CreatedAt.IsZero() {
		created = mach.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC")
	}

	lines = append(lines,
		fmt.Sprintf("ID:          %s", SanitizeTerminalText(mach.ID)),
		fmt.Sprintf("Hostname:    %s", SanitizeTerminalText(mach.Hostname)),
		fmt.Sprintf("DNS Name:    %s", SanitizeTerminalText(fqdn)),
		fmt.Sprintf("Private IP:  %s", mach.IP),
		fmt.Sprintf("Status:      %s", statusText),
		fmt.Sprintf("Created At:  %s", created),
		fmt.Sprintf("Source:      %s", modeLabel(m.snapshot.Simulated)),
		"",
		titleStyle.Render("WireGuard Inspection"),
	)

	if m.snapshot.Simulated {
		lines = append(lines, mutedStyle.Render("Simulated machine: not backed by a real WireGuard peer."))
	} else if !m.deps.Config.WireGuard.Enabled {
		lines = append(lines, mutedStyle.Render("WireGuard inspection is disabled in configuration."))
	} else if m.snapshot.WGError != "" {
		lines = append(lines, errorStyle.Render("WireGuard unavailable: "+SanitizeTerminalText(m.snapshot.WGError)))
	} else if m.snapshot.WGStatus != nil {
		if peer, ok := m.snapshot.WGStatus.FindPeerForIP(mach.IP); ok {
			lines = append(lines,
				fmt.Sprintf("Interface:   %s", SanitizeTerminalText(m.snapshot.WGStatus.Interface)),
				fmt.Sprintf("Peer Key:    %s", SanitizeTerminalText(peer.PublicKey)),
				fmt.Sprintf("Endpoint:    %s", SanitizeTerminalText(peer.Endpoint)),
				fmt.Sprintf("Transfer:    rx=%d B, tx=%d B", peer.TransferRxBytes, peer.TransferTxBytes),
			)
		} else {
			lines = append(lines, mutedStyle.Render("No WireGuard peer AllowedIPs match "+mach.IP.String()))
		}
	} else {
		lines = append(lines, mutedStyle.Render("WireGuard status not yet inspected."))
	}

	return panelStyle.Width(width).Render(strings.Join(lines, "\n"))
}

func (m Model) renderDNS(width int) string {
	lines := []string{titleStyle.Render("DNS Server Status")}
	if m.snapshot.DNSStatus == nil {
		lines = append(lines, mutedStyle.Render("DNS service is not attached or unavailable."))
		return panelStyle.Width(width).Render(strings.Join(lines, "\n"))
	}

	st := m.snapshot.DNSStatus
	state := disconnectedStyle.Render("STOPPED")
	if st.Running {
		state = connectedStyle.Render("RUNNING")
	}

	lines = append(lines,
		fmt.Sprintf("Server State:       %s", state),
		fmt.Sprintf("UDP Listener:       %v", st.UDPRunning),
		fmt.Sprintf("TCP Listener:       %v", st.TCPRunning),
		fmt.Sprintf("Listen Address:     %s", st.ListenAddr),
		fmt.Sprintf("Authoritative Zone: %s", st.Domain),
		fmt.Sprintf("Default TTL:        %d seconds", st.TTL),
		"",
		titleStyle.Render("Observed Query Statistics"),
		fmt.Sprintf("Total Queries:      %d", st.Stats.TotalQueries),
		fmt.Sprintf("A Record Hits:      %d", st.Stats.ARecordHits),
		fmt.Sprintf("NXDOMAIN Responses: %d", st.Stats.NXDomainCount),
		fmt.Sprintf("Unsupported Types:  %d", st.Stats.UnsupportedTypeCount),
		fmt.Sprintf("Errors:             %d", st.Stats.ErrorCount),
	)
	return panelStyle.Width(width).Render(strings.Join(lines, "\n"))
}

func (m Model) renderEvents(width, maxRows int) string {
	lines := []string{
		titleStyle.Render(fmt.Sprintf("Application Events (%d / %d max)", len(m.snapshot.Events), m.deps.Events.Limit())),
	}
	if len(m.snapshot.Events) == 0 {
		lines = append(lines, mutedStyle.Render("No events recorded."))
		return panelStyle.Width(width).Render(strings.Join(lines, "\n"))
	}

	start := min(m.eventOffset, len(m.snapshot.Events)-1)
	end := min(len(m.snapshot.Events), start+maxRows)
	for i := start; i < end; i++ {
		ev := m.snapshot.Events[i]
		lines = append(lines, fmt.Sprintf("%s [%-5s] %-10s %s",
			ev.Timestamp.Format("2006-01-02 15:04:05"),
			ev.Level,
			truncate(SanitizeTerminalText(ev.Source), 10),
			truncate(SanitizeTerminalText(ev.Message), max(16, width-38)),
		))
	}
	return panelStyle.Width(width).Render(strings.Join(lines, "\n"))
}

func (m Model) renderHelp(width int) string {
	lines := []string{
		titleStyle.Render("Keyboard Shortcuts"),
		"  q / Ctrl+C    Quit TUI cleanly",
		"  ?             Toggle Help view",
		"  r             Refresh displayed data",
		"  ↑ / ↓ (j / k) Navigate machine list or scroll events",
		"  Enter         Open selected machine details",
		"  Esc           Return to Overview",
		"  Tab           Switch to next view",
		"  Shift+Tab     Switch to previous view",
		"  1 - 6         Jump directly to Overview/Machines/Details/DNS/Events/Help",
		"  s             Toggle Simulation Mode (when simulator is attached)",
	}
	return panelStyle.Width(width).Render(strings.Join(lines, "\n"))
}

func (m Model) renderFooter(width int) string {
	help := "q:quit  ?:help  r:refresh  ↑/↓:select  Enter:details  Esc:overview  Tab:next-view"
	if m.deps.Simulator != nil {
		help += "  s:sim-mode"
	}
	return mutedStyle.Render(truncate(help, width))
}

func modeLabel(sim bool) string {
	if sim {
		return "SIMULATED (app-level only)"
	}
	return "LIVE REGISTRY"
}

func truncate(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}
