# BuildWire-DNS

**A lightweight private DNS resolver, IPv4 allocator, machine registry, and Terminal User Interface (TUI) built in Go to work alongside an existing WireGuard network.**

BuildWire-DNS lets machines on a private WireGuard network resolve each other using human-readable hostnames (such as `desktop.wiredns` and `server.wiredns`) instead of memorizing private IPv4 addresses. WireGuard continues to handle encrypted tunnels, peer authentication, routing, and `AllowedIPs`, while BuildWire-DNS manages machine identity, private IPv4 allocation, hostname-to-IP mapping, UDP/TCP DNS resolution, atomic JSON persistence, read-only WireGuard inspection, and terminal-based monitoring.

## Performance Highlights

BuildWire-DNS was benchmarked across its core hot paths—IPv4 allocation and release, registry lookups and registration, in-memory DNS query handling, and atomic JSON state persistence—using `go test -run '^$' -bench=. -benchmem -count=5 ./...`. Because this is the initial implementation without a prior baseline, the measurements below are presented as a latest benchmark snapshot rather than a before/after optimization comparison.

### Latest benchmark snapshot

These are isolated component and handler benchmarks from a 5-run local suite (`-count=5`). See [11. Performance Optimizations](#11-performance-optimizations) for methodology and limitations.

| Benchmark | Workload | Metric (5-run range) | Memory / Allocations |
|---|---|---:|---:|
| `BenchmarkAllocateRelease` | Single allocate + release (`/16`) | 67.37–84.13 ns/op | 0 B/op / 0 allocs/op |
| `BenchmarkAllocate` | Sequential allocation (`/8`) | 313.2–338.9 ns/op | 139–163 B/op / 0 allocs/op |
| `BenchmarkRelease` | Sequential release (`/8`) | 216.3–264.7 ns/op | 20–24 B/op / 0 allocs/op |
| `BenchmarkRegistryLookupByHostname` | Hostname lookup (500 machines) | 88.94–90.62 ns/op | 16 B/op / 1 allocs/op |
| `BenchmarkRegistryLookupByIP` | IP lookup (500 machines) | 44.93–46.07 ns/op | 0 B/op / 0 allocs/op |
| `BenchmarkRegistryRegister` | Atomic register + IP alloc (`/8`) | 1,812–1,903 ns/op | 1,053–1,054 B/op / 1 allocs/op |
| `BenchmarkRegistryConcurrentLookup` | Parallel hostname lookup (`RunParallel`) | 48.24–51.52 ns/op | 16 B/op / 1 allocs/op |
| `BenchmarkDNSHandleQuery` | Single `A` query handler | 314.9–370.2 ns/op | 312 B/op / 7 allocs/op |
| `BenchmarkDNSConcurrentLookup` | Parallel `A` query handler | 116.3–146.3 ns/op | 312 B/op / 7 allocs/op |
| `BenchmarkPersistenceSave` | Atomic JSON save (100 machines) | 215.5–244.1 µs/op | 44,643–44,695 B/op / 215 allocs/op |

`BenchmarkDNSHandleQuery` and `BenchmarkDNSConcurrentLookup` measure the DNS message handler (`HandleQueryForTest`) with a no-op `dns.ResponseWriter` rather than full UDP/TCP socket round-trips, and `BenchmarkRegistryLookup*` measures isolated in-memory map lookups. They do not represent end-to-end network throughput.

<text>Benchmark methodology:</text>

- Executed with `go test -run '^$' -bench=. -benchmem -count=5 ./...` across all packages.
- Results are local measurements, not production capacity guarantees.
- Hardware & OS: AMD Ryzen 5 5600H with Radeon Graphics (12 logical CPUs), Linux, `amd64`, Go 1.26.0 (module target `go 1.25.0`).

---

## Engineering Highlights

- **Concurrent-safe private IP allocation:** Watermark + free-list IPv4 allocator using `net/netip` that avoids network/broadcast addresses on conventional subnets (`<= /30`), supports `/31` point-to-point pools, and operates without unbounded random retry loops.
- **Hostname-based machine registry:** `sync.RWMutex`-protected authoritative store maintaining consistent `byID`, `byHostname`, and `byIP` indexes with RFC 1123 hostname normalization and atomic IP rollback on registration failure.
- **Registry-backed UDP & TCP DNS:** `miekg/dns` authoritative server resolving `A` records directly from the registry, returning `NXDOMAIN` for unknown hosts and `NOERROR` (empty answer) for unsupported query types, with atomic query counters.
- **Atomic JSON persistence:** Safe state persistence using temporary files, `0600` permissions, `fsync`, and atomic `rename`, with full registry and allocator restoration on startup.
- **Read-only WireGuard inspection:** Context-aware, argument-separated `wg show <iface> dump` inspection with injectable command execution for rootless unit testing.
- **Application-level network simulator:** Demonstrates machine lifecycle, IP assignment, hostname lookup, disconnect/reconnect, and logical connectivity eligibility without creating interfaces or sending real packets.
- **Terminal-only dashboard (TUI):** Keyboard-driven Bubble Tea + Lipgloss interface with 6 views, non-blocking async snapshots, bounded event history, and explicit simulation mode labeling.
- **Static security & race verification:** Clean `go test -race ./...`, `go vet ./...`, `go mod verify`, and zero-issue `gosec ./...` scans, plus symlink/permission-hardened persistence and terminal escape-sequence sanitization. See [Security & Threat Model](docs/security.md).

## Technology Stack

| Technology | Purpose |
|---|---|
| Go (`1.25.0`) | Core application, CLI, and concurrency-safe services |
| `net/netip` | Immutable IPv4 address and CIDR prefix handling |
| `github.com/miekg/dns` | Authoritative UDP and TCP DNS server |
| `sync` & `sync/atomic` | Registry/allocator synchronization and lock-free DNS counters |
| `gopkg.in/yaml.v3` | YAML configuration parsing |
| JSON (`encoding/json`) | Persistent machine state serialization |
| WireGuard tools (`wg`) | Optional read-only interface and peer inspection |
| `github.com/charmbracelet/bubbletea` | Terminal UI event loop and state management |
| `github.com/charmbracelet/lipgloss` | Terminal layout and styling |
| `log/slog` | Structured application logging |
| Go testing & benchmarks | Unit, integration, race, coverage, and benchmark suites |
| `gosec` | Static security analysis |

---

## Table of Contents

1. [Overview](#1-overview)
2. [Features](#2-features)
3. [Architecture](#3-architecture)
4. [Application Flow](#4-application-flow)
5. [Project Structure](#5-project-structure)
6. [Modules](#6-modules)
7. [CLI Reference](#7-cli-reference)
8. [Terminal User Interface](#8-terminal-user-interface)
9. [State Storage Design](#9-state-storage-design)
10. [Reliability and Fault Tolerance](#10-reliability-and-fault-tolerance)
11. [Performance Optimizations](#11-performance-optimizations)
12. [Testing](#12-testing)
13. [Running Locally](#13-running-locally)
14. [Design Decisions](#14-design-decisions)
15. [Future Improvements](#15-future-improvements)

---

## 1. Overview

<details>
<summary>Expand Overview</summary>

Private WireGuard networks assign static private IP addresses (such as `10.10.0.2`, `10.10.0.3`, `10.10.0.4`) to each peer. Remembering and typing raw IP addresses across laptops, desktops, and servers becomes error-prone as a network grows.

BuildWire-DNS solves this by adding a lightweight private DNS and machine registry layer on top of an existing WireGuard network so peers can be addressed by names like `desktop.wiredns` or `server.wiredns`.

### Responsibility separation

- **WireGuard handles:** encrypted tunnels, peer authentication, network routing, `AllowedIPs`, and private packet transport.
- **BuildWire-DNS handles:** machine registration and identity, private IPv4 allocation, hostname validation and mapping, UDP/TCP DNS resolution, persistent machine state, read-only WireGuard inspection, and terminal-based monitoring.

BuildWire-DNS does **not** implement a VPN, create WireGuard interfaces, modify peer configurations, or replace WireGuard.

</details>

---

## 2. Features

<details>
<summary>Expand Features</summary>

### Implemented

- **Private IPv4 allocation:** Configurable CIDR subnets (default `10.10.0.0/24`), network/broadcast avoidance (`<= /30`), `/31` RFC 3021 support, release/reuse, exhaustion errors, and `AllocateSpecific` for recovery.
- **Machine identity and registry:** `ID`, `Hostname`, `IP` (`netip.Addr`), `Status` (`connected`/`disconnected`), `CreatedAt`, RFC 1123 hostname normalization, duplicate ID/hostname/IP prevention, and atomic registration rollback.
- **UDP and TCP DNS server:** Authoritative `A` record resolution backed directly by the registry, configurable domain (`wiredns`) and TTL (`60s`), `NXDOMAIN` for unknown names, `NOERROR` (empty answer) for unsupported types, `FORMERR` for malformed queries, and atomic query statistics.
- **Persistence and recovery:** Atomic JSON state writes (`0600` permissions, `fsync`, `rename`) and startup restoration into both registry and allocator.
- **Network simulator:** Rootless, application-level simulation of registration, IP assignment, lookup, disconnect/reconnect, deregistration, and logical connectivity eligibility.
- **WireGuard inspection:** Optional read-only `wg show <iface> dump` parsing for interface/peer/AllowedIPs inspection with injectable command execution.
- **Terminal User Interface (TUI):** Keyboard-driven Bubble Tea dashboard with 6 views (`Overview`, `Machines`, `Machine Details`, `DNS`, `Events`, `Help`), bounded event log, resize handling, and explicit simulation mode toggle.
- **CLI:** `serve`, `simulate`, `tui`, `validate-config`, and `version` subcommands.

### Planned (not implemented)

- Dynamic runtime machine registration API/IPC from outside the process.
- Additional DNS record types (`AAAA`, `PTR`, `SRV`) and TTL-aware DNS response caching.
- Live WireGuard peer-to-registry synchronization daemons.

</details>

---

## 3. Architecture

<details>
<summary>Expand Architecture</summary>

```mermaid
flowchart LR
    CLI["cmd/wiredns CLI"] --> CFG["internal/config"]
    CLI --> PERS["internal/persistence"]
    CLI --> REG["internal/registry"]
    CLI --> DNS["internal/dnsserver (UDP & TCP)"]
    CLI --> SIM["internal/simulator"]
    CLI --> WG["internal/wireguard (Read-Only)"]
    CLI --> TUI["internal/tui (Bubble Tea)"]

    REG --> ALLOC["internal/allocator"]
    REG --> MACH["internal/machine"]
    PERS --> REG
    DNS --> REG
    SIM --> REG
    TUI --> REG
    TUI --> DNS
    TUI --> WG
    TUI --> SIM
```

| Component | Responsibility |
|---|---|
| `cmd/wiredns` | CLI command dispatch, `log/slog` configuration, service wiring, and signal handling. |
| `internal/config` | YAML configuration loading, defaults, and validation. |
| `internal/machine` | Machine struct, status constants, and field/JSON validation. |
| `internal/allocator` | Thread-safe IPv4 CIDR address allocation, release, and capacity stats. |
| `internal/registry` | Authoritative machine indexes (`byID`, `byHostname`, `byIP`) and atomic registration. |
| `internal/persistence` | Atomic JSON state persistence and startup restoration. |
| `internal/dnsserver` | `miekg/dns` UDP/TCP authoritative DNS server and query counters. |
| `internal/wireguard` | Read-only `wg` CLI inspection and `dump` parser. |
| `internal/simulator` | Application-level lifecycle and connectivity eligibility simulator. |
| `internal/tui` | Terminal-only Bubble Tea + Lipgloss dashboard and bounded `EventLog`. |

</details>

---

## 4. Application Flow

<details>
<summary>Expand Application Flow</summary>

### Startup, DNS resolution, and shutdown

```mermaid
sequenceDiagram
    participant CLI as cmd/wiredns
    participant Cfg as internal/config
    participant Store as internal/persistence
    participant Reg as internal/registry
    participant Alloc as internal/allocator
    participant DNS as internal/dnsserver

    CLI->>Cfg: Load & validate YAML config
    CLI->>Alloc: NewAllocatorWithPrefix(subnet)
    CLI->>Reg: NewRegistry(alloc)
    CLI->>Store: LoadAndRestore(reg)
    Store->>Reg: RegisterExisting(machine)
    Reg->>Alloc: AllocateSpecific(ip)
    CLI->>DNS: Start UDP & TCP listeners
    Note over DNS,Reg: Incoming A query -> NormalizeHostname -> Reg.GetByHostname -> A record or NXDOMAIN
    CLI->>DNS: ShutdownWithTimeout(5s) on SIGINT/SIGTERM
    CLI->>Store: Save(reg) atomically
```

### TUI startup and refresh flow

1. `wiredns tui` loads configuration, restores persisted machines, starts an embedded DNS server (if the listen address is available; otherwise records a warning and displays `DNS unavailable`), and initializes a `simulator.Simulator` for optional simulation inspection.
2. `tui.Model.Init()` triggers an initial `refreshCmd()` and a periodic `tea.Tick` at `tui.refresh_interval` (default `2s`).
3. `collectSnapshot(ctx)` runs inside the `tea.Cmd` goroutine with a 2-second context timeout, reading `Registry.List()`, `Registry.AllocatorStats()`, `DNSServer.Status()`, `EventLog.Snapshot()`, and (when enabled and not in simulated mode) `WGInspector.Inspect(...)`.
4. Pressing `q` or `Ctrl+C` emits `tea.Quit`, restores the terminal from alt-screen mode, shuts down the DNS server, and saves state.

</details>

---

## 5. Project Structure

<details>
<summary>Expand Project Structure</summary>

```text
BuildWire-DNS/
├── cmd/
│   └── wiredns/
│       └── main.go
├── configs/
│   └── wiredns.yaml
├── docs/
│   └── architecture.md
├── internal/
│   ├── allocator/
│   │   ├── allocator.go
│   │   └── allocator_test.go
│   ├── config/
│   │   ├── config.go
│   │   └── config_test.go
│   ├── dnsserver/
│   │   ├── dnsserver.go
│   │   └── dnsserver_test.go
│   ├── machine/
│   │   ├── machine.go
│   │   └── machine_test.go
│   ├── persistence/
│   │   ├── persistence.go
│   │   └── persistence_test.go
│   ├── registry/
│   │   ├── registry.go
│   │   └── registry_test.go
│   ├── simulator/
│   │   ├── simulator.go
│   │   └── simulator_test.go
│   ├── tui/
│   │   ├── events.go
│   │   ├── model.go
│   │   ├── tui_test.go
│   │   └── view.go
│   └── wireguard/
│       ├── wireguard.go
│       └── wireguard_test.go
├── .gitignore
├── LICENSE
├── Makefile
├── README.md
├── go.mod
└── go.sum
```

</details>

---

## 6. Modules

<details>
<summary>Expand Modules</summary>

- **`cmd/wiredns`**: CLI entry point implementing `serve`, `simulate`, `tui`, `validate-config`, and `version`.
- **`internal/machine`**: Defines `Machine`, `Status` (`StatusConnected`, `StatusDisconnected`), `IsValid()`, and `Validate()`. Independent of DNS, TUI, and WireGuard.
- **`internal/allocator`**: Implements `Allocator` with `NewAllocator()`, `NewAllocatorWithPrefix(cidr)`, `Allocate()`, `AllocateSpecific(addr)`, `Release(addr)`, `IsAllocated(addr)`, `Subnet()`, and `Stats()`. Uses a sequential watermark and free-list for O(1) amortized allocation/release.
- **`internal/registry`**: Implements `Registry` with `Register`, `RegisterExisting`, `Deregister`, `GetByID`, `GetByHostname`, `GetByIP`, `UpdateStatus`, `List`, `Count`, `AllocatorStats`, and `NormalizeHostname`. Enforces unique IDs, hostnames, and IPs.
- **`internal/simulator`**: Implements `Simulator` with `RegisterMachine`, `LookupHostname`, `Disconnect`, `Reconnect`, `Deregister`, `CheckConnectivityEligibility`, and `RunDefaultScenario`.
- **`internal/dnsserver`**: Implements `Server` on top of `github.com/miekg/dns` with dual UDP/TCP listeners, `Start`, `Shutdown`, `ShutdownWithTimeout`, `Addr`, `Status`, and `HandleQueryForTest`.
- **`internal/wireguard`**: Implements `Inspector` with injectable `Runner` and `LookPathFunc`, `ValidateInterfaceName`, `Inspect`, `ParseDump`, and `FindPeerForIP`.
- **`internal/persistence`**: Implements `Store` with `Save`, `SaveMachines`, and `LoadAndRestore`.
- **`internal/config`**: Implements `Config`, `DefaultConfig()`, `Load(path)`, `RefreshDuration()`, and `Validate()`.
- **`internal/tui`**: Implements `Model`, `Dependencies`, `Snapshot`, `EventLog`, and Lipgloss-styled terminal views.

</details>

---

## 7. CLI Reference

<details>
<summary>Expand CLI Reference</summary>

| Command | Purpose | Flags |
|---|---|---|
| `wiredns serve` | Start UDP & TCP DNS server with persistence and optional WireGuard inspection | `--config <path>` (default `configs/wiredns.yaml`) |
| `wiredns simulate` | Run the application-level network simulator and print step-by-step output | `--config <path>` (default `configs/wiredns.yaml`) |
| `wiredns tui` | Launch the terminal user interface | `--config <path>`, `--simulate` |
| `wiredns validate-config` | Load and validate a YAML configuration file without starting services | `--config <path>` (default `configs/wiredns.yaml`) |
| `wiredns version` | Print the BuildWire-DNS version | — |

### Examples

```bash
go run ./cmd/wiredns validate-config --config configs/wiredns.yaml
go run ./cmd/wiredns simulate --config configs/wiredns.yaml
go run ./cmd/wiredns serve --config configs/wiredns.yaml
go run ./cmd/wiredns tui --config configs/wiredns.yaml
go run ./cmd/wiredns version
```

</details>

---

## 8. Terminal User Interface

<details>
<summary>Expand Terminal User Interface</summary>

BuildWire-DNS provides a **terminal-only** UI built with `bubbletea` and `lipgloss`. It is not a GUI or web dashboard.

### Views

1. **Overview (`1`)**: Header (version, app state, DNS state, active view, simulation badge when active), network capacity summary, compact machines table, and service/event summary.
2. **Machines (`2`)**: Scrollable table (`ID`, `HOSTNAME`, `PRIVATE IP`, `STATUS`, `CREATED (UTC)`) with `[CONNECTED]` / `[DISCONNECTED]` indicators and empty-state handling.
3. **Machine Details (`3`)**: Selected machine metadata, FQDN, and read-only WireGuard peer inspection (or honest disabled/unavailable status).
4. **DNS (`4`)**: Server state, UDP/TCP listener status, listen address, domain, TTL, and observed query counters.
5. **Events (`5`)**: Scrollable bounded event history (`tui.event_history_limit`, default 100).
6. **Help (`6` or `?`)**: Keyboard shortcut reference.

### Keyboard shortcuts

| Key | Action |
|---|---|
| `q` / `Ctrl+C` | Quit TUI and restore terminal |
| `?` | Toggle Help view |
| `r` | Refresh displayed snapshot |
| `↑` / `↓` (`k` / `j`) | Navigate machines or scroll events |
| `Enter` | Open selected machine details |
| `Esc` | Return to Overview |
| `Tab` / `Shift+Tab` | Cycle views |
| `1`–`6` | Jump directly to a view |
| `s` | Toggle Simulation Mode (labeled `SIMULATED MODE`) |

</details>

---

## 9. State Storage Design

<details>
<summary>Expand State Storage Design</summary>

Machine state is stored in JSON (default `./data/machines.json`) using a versioned envelope:

```json
{
  "version": 1,
  "machines": [
    {
      "id": "m1",
      "hostname": "desktop",
      "ip": "10.10.0.1",
      "status": "connected",
      "created_at": "2026-12-29T09:30:00Z"
    }
  ]
}
```

### Atomic write & recovery guarantees

- **Atomic writes:** `Store.Save` writes to a temporary file in the target directory, sets `0600` permissions, calls `Sync()`, closes the handle, and atomically renames the file into place.
- **Startup recovery:** `Store.LoadAndRestore` returns `0, nil` if the state file does not exist yet. If present, corrupt JSON, duplicate IDs/hostnames/IPs, or out-of-subnet addresses return explicit errors rather than silently dropping registrations.
- **Allocator synchronization:** Each restored machine reserves its exact IP via `Allocator.AllocateSpecific` so subsequent allocations never collide with restored peers.

</details>

---

## 10. Reliability and Fault Tolerance

<details>
<summary>Expand Reliability and Fault Tolerance</summary>

- **Consistent lock ordering:** `Registry.mu` (`sync.RWMutex`) -> `Allocator.mu` (`sync.Mutex`); `Allocator` never calls `Registry`.
- **Atomic registration rollback:** If IP allocation succeeds in `Registry.Register` but validation or map insertion fails, the IP is immediately released back to `Allocator`.
- **DNS hardening:** Authoritative-only (`RecursionAvailable = false`), single-question policy (`FORMERR` otherwise), `ReadTimeout`/`WriteTimeout` (`3s`), `MaxTCPQueries` (`128`), and bounded concurrency (`MaxConcurrent: 1024`).
- **No stale DNS cache:** `dnsserver.Server` queries `Registry` directly on every request, so deregistrations take effect immediately.
- **Non-blocking TUI & output sanitization:** `collectSnapshot` runs asynchronously in a `tea.Cmd` with a 2-second timeout, and `SanitizeTerminalText` strips ANSI CSI/OSC escape sequences and control characters before rendering.
- **Filesystem & process boundaries:** `persistence.Store` rejects symlinks, non-regular files, group/world permissions (`perm & 0077 != 0`), unknown JSON fields, and files `> 16 MiB`. `wireguard.Inspector` validates interface names, caps output at `1 MiB`, and invokes `exec.CommandContext(ctx, "wg", ...)` without a shell. See [docs/security.md](docs/security.md).

</details>

---

## 11. Performance Optimizations

<details>
<summary>Expand Performance Optimizations</summary>

### Allocation strategy

Instead of scanning or using unbounded random retry loops as a subnet approaches exhaustion, `internal/allocator` combines a sequential `nextOffset` watermark with a `free` stack of released offsets. Both `Allocate` and `Release` run in O(1) amortized time with zero heap allocations on steady-state allocate/release cycles (`BenchmarkAllocateRelease`: ~67–84 ns/op, 0 B/op, 0 allocs/op).

### Registry and DNS lookups

- `Registry` maintains `byID`, `byHostname`, and `byIP` maps under a `sync.RWMutex`, allowing concurrent `GetByHostname` lookups (`BenchmarkRegistryConcurrentLookup`: ~48–52 ns/op, 16 B/op, 1 allocs/op) and zero-allocation IP lookups (`BenchmarkRegistryLookupByIP`: ~45–46 ns/op, 0 B/op, 0 allocs/op).
- `dnsserver.Server` tracks query metrics with `sync/atomic.Uint64` counters instead of taking a mutex on the query hot path.

</details>

---

## 12. Testing

<details>
<summary>Expand Testing</summary>

### Validation commands

```bash
gofmt -w .
go test ./...
go test -v ./...
go test -race ./...
go test -cover ./...
go vet ./...
go build ./...
go mod verify
gosec ./...
govulncheck ./...
go test -run '^$' -bench=. -benchmem -count=5 ./...
```

### Observed coverage by package

| Package | Statement Coverage |
|---|---:|
| `internal/machine` | 100.0% |
| `internal/allocator` | 96.6% |
| `internal/config` | 87.5% |
| `internal/wireguard` | 85.2% |
| `internal/registry` | 82.0% |
| `internal/dnsserver` | 76.1% |
| `internal/simulator` | 72.6% |
| `internal/persistence` | 71.9% |
| `internal/tui` | 70.9% |

`gosec ./...` reported 0 issues across 12 files (2,826 lines).

</details>

---

## 13. Running Locally

<details>
<summary>Expand Running Locally</summary>

### Prerequisites

- Go 1.25.0 or newer
- Optional: `wireguard-tools` (`wg`) if enabling `wireguard.enabled: true`
- Optional: `gosec` for static security analysis

### Build and run

```bash
git clone https://github.com/deepesh-kumar-pandey/BuildWire-DNS.git
cd BuildWire-DNS
go mod download

# Validate configuration
go run ./cmd/wiredns validate-config --config configs/wiredns.yaml

# Run application-level simulator (no real tunnels or packets)
go run ./cmd/wiredns simulate --config configs/wiredns.yaml

# Start DNS server (UDP & TCP on 127.0.0.1:5353 by default)
go run ./cmd/wiredns serve --config configs/wiredns.yaml

# Launch Terminal User Interface
go run ./cmd/wiredns tui --config configs/wiredns.yaml
```

### Example DNS query

With `wiredns serve` running and a machine `desktop` registered:

```bash
dig @127.0.0.1 -p 5353 desktop.wiredns A
```

</details>

---

## 14. Design Decisions

<details>
<summary>Expand Design Decisions</summary>

- **WireGuard remains separate:** BuildWire-DNS does not implement encrypted tunneling or modify WireGuard configs, keeping privileges and blast radius minimal.
- **`net/netip` over `net.IP`:** Value types, IPv4-only checks, and CIDR prefix containment are cleaner and allocation-free.
- **JSON persistence for initial version:** Human-readable, atomic via temp-file + `rename`, and avoids external database dependencies.
- **Direct registry reads in DNS:** Avoids stale cache bugs during machine registration and deregistration.
- **Bubble Tea + Lipgloss TUI:** Keeps the tool terminal-first, keyboard-driven, and free of web/GUI dependencies.
- **Injectable WireGuard runner:** Enables deterministic unit tests without root privileges or kernel WireGuard interfaces.

</details>

---

## 15. Future Improvements

<details>
<summary>Expand Future Improvements</summary>

All items below are **planned**, not implemented:

- Authenticated local control socket / CLI subcommands for live machine registration and deregistration against a running `wiredns serve` process.
- Additional DNS record types (`AAAA`, `PTR`, `SRV`) and optional TTL-aware caching with explicit registry invalidation hooks.
- Live WireGuard peer-to-registry reconciliation hints in the TUI.
- End-to-end UDP/TCP network load benchmarks.
- Integration tests against real WireGuard interfaces in isolated test environments.

</details>

---

## License

This project is licensed under the [MIT License](LICENSE).

Copyright (c) 2026 Deepesh Kumar Pandey.
