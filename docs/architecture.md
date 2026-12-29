# BuildWire-DNS Architecture

BuildWire-DNS is a lightweight private DNS and machine registry layer designed to operate alongside an existing WireGuard network. WireGuard handles encrypted tunnels, peer authentication, routing, and `AllowedIPs`; BuildWire-DNS manages machine identity, private IPv4 allocation, hostname-to-IP mapping, UDP/TCP DNS resolution, JSON persistence, read-only WireGuard inspection, and a terminal user interface (TUI).

## 1. Overall Architecture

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

## 2. Package Responsibilities

| Package | Responsibility |
|---|---|
| `cmd/wiredns` | CLI entry point (`serve`, `simulate`, `tui`, `validate-config`, `version`), `log/slog` setup, and `SIGINT`/`SIGTERM` graceful shutdown. |
| `internal/config` | YAML configuration loading (`configs/wiredns.yaml`), defaults, and strict validation of listen addresses, DNS domain, TTL, CIDR subnet, WireGuard interface name, log level, and TUI settings. |
| `internal/machine` | Core `Machine` model (`ID`, `Hostname`, `IP` via `net/netip`, `Status`, `CreatedAt`), status constants (`connected`/`disconnected`), and JSON/field validation. |
| `internal/allocator` | Thread-safe IPv4 CIDR allocator avoiding network/broadcast addresses on conventional subnets (`<= /30`), supporting `/31` RFC 3021, `Allocate`, `AllocateSpecific`, `Release`, and `Stats`. |
| `internal/registry` | Authoritative concurrency-safe machine store (`byID`, `byHostname`, `byIP` indexes), RFC 1123 hostname normalization/validation, atomic registration with IP rollback on failure, and deregistration cleanup. |
| `internal/persistence` | Atomic JSON state persistence (`0600` permissions, temp file + `Sync` + `Close` + `Rename`) and startup recovery into `Registry` and `Allocator`. |
| `internal/dnsserver` | `miekg/dns` UDP and TCP authoritative DNS server resolving `A` records from `Registry`, returning `NXDOMAIN` for unknown hosts and `NOERROR` (empty answer) for unsupported types, with atomic query counters. |
| `internal/wireguard` | Context-aware, argument-separated `wg show <iface> dump` inspection with injectable command runner for unit testing. Never creates interfaces or modifies peers/routes/configs. |
| `internal/simulator` | Application-level lifecycle simulator (registration, IP allocation, lookup, disconnect/reconnect, deregistration, connectivity eligibility) without OS networking or root privileges. |
| `internal/tui` | Terminal-only Bubble Tea + Lipgloss dashboard with 6 views (`Overview`, `Machines`, `Machine Details`, `DNS`, `Events`, `Help`), bounded `EventLog`, non-blocking async refresh, and explicit simulation mode toggle. |

## 3. Lifecycles & Flows

### Machine Registration & IP Allocation Lifecycle
1. Caller invokes `Registry.Register(id, hostname)`.
2. `Registry` trims `id`, normalizes/validates `hostname` (`NormalizeHostname`), and acquires `Registry.mu.Lock()`.
3. `Registry` checks `byID` and `byHostname` for duplicates.
4. `Registry` calls `Allocator.Allocate()`, which pops from its free-list or advances its sequential watermark in O(1) amortized time.
5. If `byIP` already contains the IP or `Machine.Validate()` fails, `Registry` calls `Allocator.Release(ip)` before returning an error.
6. Otherwise, `Registry` inserts into `byID`, `byHostname`, and `byIP` atomically.

### DNS Resolution Flow
1. `dnsserver.Server` receives a UDP or TCP query via `miekg/dns`.
2. Empty/malformed questions return `FORMERR`.
3. `lookupQuestion` normalizes the query name, checks the configured domain suffix (e.g., `.wiredns`), and queries `Registry.GetByHostname` directly (avoiding stale caches).
4. Unknown names return `NXDOMAIN`; known names with non-`A` query types return `NOERROR` with an empty answer section; `A` queries return the registered IPv4 address with configured TTL.

### Persistence & Recovery
- On startup, `persistence.Store.LoadAndRestore` reads `state_file` (returning `0, nil` if absent).
- Corrupt JSON, duplicate IDs/hostnames/IPs, or out-of-subnet addresses fail loudly.
- Valid records are restored via `Registry.RegisterExisting`, which reserves each machine's exact IP in `Allocator.AllocateSpecific`.
- Writes serialize through `Store.mu` and use temp-file + `Chmod(0600)` + `Sync()` + `Close()` + `Rename()`.

## 4. Concurrency Model & Lock Ordering

- `Registry.mu` (`sync.RWMutex`) -> `Allocator.mu` (`sync.Mutex`). `Allocator` never calls back into `Registry`, preventing lock-order inversion.
- `dnsserver.Server` uses `atomic.Uint64` for query statistics and `sync.Mutex` only for lifecycle state (`Start`/`Shutdown`/`Status`).
- `tui.EventLog` uses a dedicated `sync.Mutex` and bounded slice capacity.
- `tui.Model` runs `collectSnapshot` inside a `tea.Cmd` goroutine with a 2-second context timeout so `wg` inspection or DNS/Registry reads never block the Bubble Tea event loop.

## 5. Graceful Shutdown

- `wiredns serve` listens for `SIGINT` and `SIGTERM` via `signal.NotifyContext`.
- On cancellation, `dnsserver.Server.ShutdownWithTimeout(5s)` drains UDP and TCP listeners, and `persistence.Store.Save(reg)` atomically flushes state to disk.
- `wiredns tui` exits on `q` or `Ctrl+C`, restores the terminal via Bubble Tea alt-screen cleanup, shuts down the embedded DNS server, and saves state.
