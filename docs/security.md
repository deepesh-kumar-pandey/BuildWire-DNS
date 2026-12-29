# BuildWire-DNS Security & Threat Model

## 1. Security Overview

BuildWire-DNS is a private DNS resolver, IPv4 allocator, machine registry, and terminal dashboard designed to operate alongside an existing WireGuard network. WireGuard provides encrypted tunnels, peer authentication, and network-level routing; BuildWire-DNS does not implement a VPN, custom cryptography, or client authentication.

This document records the threat model, implemented protections, external operating-system dependencies, and known limitations. BuildWire-DNS is **not** immune to attack; when bound to non-loopback interfaces, OS firewall rules and WireGuard peer isolation remain critical security boundaries.

## 2. Threat Model

| Threat | Attack Surface | Impact | Existing / Implemented Protection | Verification |
|---|---|---|---|---|
| Malformed / multi-question DNS packets | UDP/TCP DNS listener | Crash, DNS smuggling, amplification | `len(r.Question) != 1` returns `FORMERR`; `RecursionAvailable = false`; no external forwarding | `TestDNSSecurityPolicies`, `FuzzDNSQueryName` |
| DNS slowloris / request flood | UDP/TCP DNS listener | FD / goroutine exhaustion | `ReadTimeout`/`WriteTimeout` (`3s`), `MaxTCPQueries` (`128`), bounded `MaxConcurrent` (`1024`) | `TestDNSSecurityPolicies`, `TestDNSConcurrentNetworkQueries` |
| Open recursive resolver abuse | UDP/TCP DNS listener | Amplification / external lookup abuse | Authoritative-only; `RecursionAvailable = false`; non-managed domains return `NXDOMAIN` | `TestDNSSecurityPolicies`, `TestDNSUnknownNXDOMAINAndUnsupportedType` |
| Hostname / ID control-char & path injection | Machine registration, JSON state | TUI escape-sequence injection, path spoofing | `ValidateID` (`[A-Za-z0-9._-]`, `<= 128` B, no `..`); `NormalizeHostname` (RFC 1123) | `TestMaliciousMachineIDsRejected`, `TestMaliciousHostnamesRejected`, `FuzzHostname` |
| Terminal escape-sequence injection | TUI rendering (`view.go`, `events.go`) | Terminal state manipulation / status spoofing | `SanitizeTerminalText` strips ANSI CSI/OSC & C0/C1 controls while preserving UTF-8 | `TestSanitizeTerminalText`, `TestEventLogSanitizesUntrustedMessages` |
| Symlink / insecure-perm state file abuse | `persistence.Store` | Arbitrary file overwrite or secret leak | `os.Lstat` rejects symlinks/non-regular files; `0600` enforced on write & checked (`&0077 == 0`) on load | `TestPersistenceRejectsSymlinkAndInsecurePerms` |
| Oversized or tampered persistence JSON | `persistence.Store` | OOM, silent field tampering, corrupt state | `16 MiB` limit (`io.LimitReader`), `DisallowUnknownFields()`, trailing-data check, atomic rollback | `TestPersistenceRejectsUnknownFieldsAndTrailingData`, `FuzzPersistenceDecode` |
| Command injection / large `wg` output | `wireguard.Inspector` | Arbitrary command execution or OOM | `ValidateInterfaceName` (`1..15` safe chars), `exec.CommandContext(ctx, "wg", ...)`, `1 MiB` output cap, `3s` timeout | `TestInspectorInvalidInterfaceAndContextCancel`, `TestWireGuardOversizedAndControlCharSanitization`, `FuzzParseDump` |
| Config path traversal / OOM | `config.Load` / `Validate` | Reading/writing outside intended paths, OOM | `1 MiB` config read limit, `..` traversal rejection on `persistence.state_file`, strict field validation | `TestConfigValidationRejectsInvalidValues`, `FuzzConfigParse` |

## 3. Protected Assets

- Machine IDs, normalized hostnames, and private IPv4 assignments.
- Allocator pool integrity (no duplicate, network, or broadcast IPs on `<= /30` subnets).
- Persistent JSON state file (`machines.json`).
- DNS server availability and authoritative response integrity.
- Terminal integrity for operators using `wiredns tui`.

## 4. Trust Boundaries

1. **External DNS clients -> `dnsserver.Server`**: Untrusted network input. DNS requests are **unauthenticated**.
2. **YAML config & JSON state -> `config` / `persistence`**: Treated as untrusted input on load (size-capped, schema-validated, symlink/permission checked).
3. **Application -> `wg` subprocess**: Treated as untrusted output (timeout-bounded, size-capped, control-char sanitized).
4. **Registry / Events / WG output -> `tui`**: Sanitized before terminal rendering.

## 5. Attack Surfaces

- UDP/TCP DNS socket (default `127.0.0.1:5353`).
- Configuration file (`configs/wiredns.yaml`) and state file (`./data/machines.json`).
- Optional `wg` CLI output when `wireguard.enabled: true`.
- CLI flags and terminal display.

## 6. DNS Security Model

- **Authoritative only**: `RecursionAvailable` is always `false`; no upstream forwarding exists.
- **Single-question policy**: Requests with `len(r.Question) != 1` receive `FORMERR`.
- **No stale cache**: Queries read directly from `registry.Registry`.
- **Disconnected machines**: Disconnected machines remain registered and resolve to their assigned IP until deregistered; connectivity eligibility is evaluated separately in `simulator`.
- **Error hygiene**: Internal errors and filesystem paths are never returned in DNS responses.

## 7. Network Exposure Assumptions

- Default listen address is **`127.0.0.1:5353`** (loopback only).
- Binding to a non-loopback or WireGuard interface IP exposes an **unauthenticated** DNS service to any host that can reach that socket. Operating alongside WireGuard does **not** authenticate DNS requests by itself; OS firewall rules and WireGuard `AllowedIPs` remain external security boundaries.

## 8. Hostname and Identity Validation

- `registry.NormalizeHostname`: trims whitespace, strips trailing `.`, lowercases, enforces `1..253` length and RFC 1123 labels (`[a-z0-9-]`, `1..63` chars, no leading/trailing `-`).
- `machine.ValidateID`: enforces `1..128` bytes, `[A-Za-z0-9._-]`, and rejects `..`, `/`, `\`, whitespace, and control bytes. Machine IDs are identifiers, **not** authentication credentials.

## 9. Persistence and Filesystem Protection

- Writes use `os.CreateTemp` in the target directory, `Chmod(0600)`, `Write`, `Sync`, `Close`, atomic `Rename`, and best-effort directory `Sync`.
- `os.Lstat` rejects symlinks and non-regular files on both load and save.
- `LoadAndRestore` rejects files with group/world permissions (`perm & 0077 != 0`), size `> 16 MiB`, unknown JSON fields, trailing JSON data, duplicate IDs/hostnames/IPs, or invalid addresses.
- **OS limitation**: POSIX atomic `rename` and `0600` permissions rely on the host filesystem; Windows or network filesystems may differ, and parent-directory symlink races are mitigated only at the target file level.

## 10. WireGuard Command Execution Security

- Read-only (`wg show <iface> dump`); never creates interfaces or modifies peers, routes, or firewalls.
- Interface names are validated (`1..15` chars `[A-Za-z0-9._-]`).
- Invokes `exec.CommandContext(ctx, "wg", "show", iface, "dump")` with fixed binary name and separate arguments (no shell).
- Output is capped at `1 MiB` and control characters are stripped. Relies on `PATH` for `wg` lookup.

## 11. TUI and Terminal Output Security

- Terminal-only Bubble Tea + Lipgloss UI; executes no shell commands.
- `SanitizeTerminalText` strips ANSI CSI/OSC escape sequences and C0/C1 control characters while preserving printable UTF-8 Unicode.
- `EventLog` is bounded (`tui.event_history_limit`, default `100`).

## 12. Concurrency and Resource-Exhaustion Protection

- Lock ordering: `Registry.mu` -> `Allocator.mu`.
- DNS: `ReadTimeout`/`WriteTimeout` (`3s`), `MaxTCPQueries` (`128`), `MaxConcurrent` (`1024`).
- Config (`1 MiB`), persistence (`16 MiB`), and `wg` output (`1 MiB`, `3s` timeout) are all bounded.

## 13. Dependency Security

- Minimal direct dependencies: `github.com/miekg/dns`, `gopkg.in/yaml.v3`, `github.com/charmbracelet/bubbletea`, `github.com/charmbracelet/lipgloss`.
- Verified with `go mod verify`, `gosec ./...` (0 issues), and `govulncheck ./...` (0 third-party symbol vulnerabilities; 4 Go 1.26.0 standard-library advisories reported against the host toolchain).

## 14. Security Testing Commands

```bash
go test -race ./...
go vet ./...
go mod verify
gosec ./...
govulncheck ./...
go test -fuzz=FuzzHostname -fuzztime=10s ./internal/registry
go test -fuzz=FuzzDNSQueryName -fuzztime=10s ./internal/dnsserver
go test -fuzz=FuzzPersistenceDecode -fuzztime=10s ./internal/persistence
go test -fuzz=FuzzParseDump -fuzztime=10s ./internal/wireguard
go test -fuzz=FuzzConfigParse -fuzztime=10s ./internal/config
```

## 15. Known Limitations

- DNS queries are unauthenticated and unencrypted on the wire (relying on loopback or WireGuard + OS firewall).
- `wg` binary resolution uses `PATH`.
- Host Go toolchain `1.26.0` carries 4 stdlib `govulncheck` advisories fixed in `1.26.1`–`1.26.6`.

## 16. Recommended Deployment Practices

- Keep `server.listen_address` on `127.0.0.1:5353` or bind strictly to a WireGuard interface IP with host firewall rules restricting access to the WireGuard subnet.
- Run as an unprivileged user; keep `machines.json` in a dedicated `0750` directory with `0600` file permissions.
- Leave `wireguard.enabled: false` unless read-only `wg` inspection is needed.
