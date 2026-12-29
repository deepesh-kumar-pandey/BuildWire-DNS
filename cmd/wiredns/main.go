package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/allocator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/config"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/dnsserver"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/persistence"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/registry"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/simulator"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/tui"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/wireguard"
)

// Version is set at build time via -ldflags "-X main.Version=...".
var Version = "0.1.0-dev"

const defaultConfigPath = "configs/wiredns.yaml"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "simulate":
		err = runSimulate(os.Args[2:])
	case "tui":
		err = runTUI(os.Args[2:])
	case "validate-config":
		err = runValidateConfig(os.Args[2:])
	case "version":
		fmt.Printf("BuildWire-DNS %s\n", Version)
		return
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		printUsage()
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`BuildWire-DNS - Private DNS & Machine Registry for WireGuard

Usage:
  wiredns <command> [flags]

Commands:
  serve            Start the BuildWire-DNS server (UDP & TCP)
  simulate         Run the application-level network simulator
  tui              Launch the Terminal User Interface
  validate-config  Validate a YAML configuration file
  version          Print application version`)
}

func loadConfigWithFallback(configPath string, explicit bool) (config.Config, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			def := config.DefaultConfig()
			return def, def.Validate()
		}
		return config.Config{}, err
	}
	return cfg, nil
}

func parseConfigFlag(name string, args []string) (string, bool, *flag.FlagSet, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to configuration YAML file")
	if err := fs.Parse(args); err != nil {
		return "", false, fs, err
	}
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicit = true
		}
	})
	return *cfgPath, explicit, fs, nil
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}

func initCoreServices(cfg config.Config, logger *slog.Logger) (*registry.Registry, *persistence.Store, int, error) {
	alloc, err := allocator.NewAllocatorWithPrefix(cfg.Network.Subnet)
	if err != nil {
		return nil, nil, 0, err
	}
	reg, err := registry.NewRegistry(alloc)
	if err != nil {
		return nil, nil, 0, err
	}

	var store *persistence.Store
	restored := 0
	if cfg.Persistence.Enabled {
		store, err = persistence.NewStore(cfg.Persistence.StateFile)
		if err != nil {
			return nil, nil, 0, err
		}
		restored, err = store.LoadAndRestore(reg)
		if err != nil {
			return nil, nil, 0, err
		}
		if logger != nil {
			logger.Info("restored machine state", "count", restored, "file", cfg.Persistence.StateFile)
		}
	}
	return reg, store, restored, nil
}

func runValidateConfig(args []string) error {
	cfgPath, _, _, err := parseConfigFlag("validate-config", args)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	fmt.Printf("Configuration valid: %s (domain=%s, subnet=%s, listen=%s)\n",
		cfgPath, cfg.Server.Domain, cfg.Network.Subnet, cfg.Server.ListenAddress)
	return nil
}

func runSimulate(args []string) error {
	cfgPath, explicit, _, err := parseConfigFlag("simulate", args)
	if err != nil {
		return err
	}
	cfg, err := loadConfigWithFallback(cfgPath, explicit)
	if err != nil {
		return err
	}

	sim, err := simulator.NewSimulator(cfg.Network.Subnet, cfg.Server.Domain)
	if err != nil {
		return err
	}
	if err := sim.RunDefaultScenario(); err != nil {
		return err
	}

	fmt.Printf("BuildWire-DNS Simulation (subnet=%s, domain=%s)\n", cfg.Network.Subnet, cfg.Server.Domain)
	fmt.Println("Note: Application-level simulation only; no WireGuard interfaces or packets were created.")
	fmt.Println()
	for i, step := range sim.Steps() {
		fmt.Printf("%2d. [%-18s] %s\n", i+1, step.Action, step.Details)
	}
	fmt.Println()
	for _, m := range sim.Registry().List() {
		fmt.Printf("    %s -> %s.%s (%s) [%s]\n", m.ID, m.Hostname, cfg.Server.Domain, m.IP, m.Status)
	}
	return nil
}

func runServe(args []string) error {
	cfgPath, explicit, _, err := parseConfigFlag("serve", args)
	if err != nil {
		return err
	}
	cfg, err := loadConfigWithFallback(cfgPath, explicit)
	if err != nil {
		return err
	}

	logger := newLogger(cfg.Logging.Level)
	reg, store, _, err := initCoreServices(cfg, logger)
	if err != nil {
		return err
	}

	reqTimeout, _ := cfg.RequestTimeoutDuration()
	srv, err := dnsserver.New(reg, dnsserver.Options{
		ListenAddress:  cfg.Server.ListenAddress,
		Domain:         cfg.Server.Domain,
		TTL:            cfg.Server.TTL,
		RequestTimeout: reqTimeout,
		MaxConcurrent:  cfg.Server.MaxConcurrent,
		Logger:         logger,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := srv.Start(ctx); err != nil {
		return err
	}
	logger.Info("BuildWire-DNS server started", "listen", srv.Addr(), "domain", cfg.Server.Domain, "subnet", cfg.Network.Subnet)

	if cfg.WireGuard.Enabled {
		insp := wireguard.NewInspector()
		wgCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		wgStatus, wgErr := insp.Inspect(wgCtx, cfg.WireGuard.Interface)
		cancel()
		if wgErr != nil {
			logger.Warn("wireguard inspection unavailable", "interface", cfg.WireGuard.Interface, "err", wgErr)
		} else {
			logger.Info("wireguard interface inspected", "interface", wgStatus.Interface, "peers", len(wgStatus.Peers))
		}
	}

	<-ctx.Done()
	logger.Info("shutting down BuildWire-DNS server")

	shutdownErr := srv.ShutdownWithTimeout(5 * time.Second)
	if store != nil {
		if err := store.Save(reg); err != nil {
			return errors.Join(shutdownErr, err)
		}
		logger.Info("saved machine state", "file", store.Path())
	}
	return shutdownErr
}

func runTUI(args []string) error {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to configuration YAML file")
	startSim := fs.Bool("simulate", false, "start in simulated mode")
	if err := fs.Parse(args); err != nil {
		return err
	}
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicit = true
		}
	})

	cfg, err := loadConfigWithFallback(*cfgPath, explicit)
	if err != nil {
		return err
	}

	events := tui.NewEventLog(cfg.TUI.EventHistoryLimit)
	events.Add(tui.LevelInfo, "config", fmt.Sprintf("loaded config (subnet=%s, domain=%s)", cfg.Network.Subnet, cfg.Server.Domain))

	reg, store, restored, err := initCoreServices(cfg, nil)
	if err != nil {
		return err
	}
	if cfg.Persistence.Enabled {
		events.Add(tui.LevelInfo, "persistence", fmt.Sprintf("restored %d machine(s) from %s", restored, cfg.Persistence.StateFile))
	}

	reqTimeout, _ := cfg.RequestTimeoutDuration()
	srv, err := dnsserver.New(reg, dnsserver.Options{
		ListenAddress:  cfg.Server.ListenAddress,
		Domain:         cfg.Server.Domain,
		TTL:            cfg.Server.TTL,
		RequestTimeout: reqTimeout,
		MaxConcurrent:  cfg.Server.MaxConcurrent,
	})
	if err != nil {
		events.Add(tui.LevelError, "dns", err.Error())
	} else {
		startCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := srv.Start(startCtx); err != nil {
			events.Add(tui.LevelWarn, "dns", fmt.Sprintf("DNS listener unavailable: %v", err))
			srv = nil
		} else {
			events.Add(tui.LevelInfo, "dns", fmt.Sprintf("listening on %s (UDP/TCP)", srv.Addr()))
			defer func() { _ = srv.ShutdownWithTimeout(3 * time.Second) }()
		}
		cancel()
	}

	sim, simErr := simulator.NewSimulator(cfg.Network.Subnet, cfg.Server.Domain)
	if simErr == nil {
		_ = sim.RunDefaultScenario()
	}

	refreshDur, _ := cfg.RefreshDuration()
	model := tui.NewModel(tui.Dependencies{
		Version:         Version,
		Config:          cfg,
		Registry:        reg,
		DNSServer:       srv,
		WGInspector:     wireguard.NewInspector(),
		Simulator:       sim,
		Events:          events,
		RefreshInterval: refreshDur,
		StartSimulated:  *startSim,
	})

	prog := tea.NewProgram(model, tea.WithAltScreen())
	if _, err := prog.Run(); err != nil {
		return err
	}

	if store != nil {
		if err := store.Save(reg); err != nil {
			return err
		}
	}
	return nil
}
