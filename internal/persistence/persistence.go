package persistence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/machine"
	"github.com/deepesh-kumar-pandey/BuildWire-DNS/internal/registry"
)

const (
	stateFileMode    os.FileMode = 0600
	maxStateFileSize int64       = 16 << 20 // 16 MiB
)

var (
	// ErrUnsafePath is returned when the state file is a symlink or non-regular file.
	ErrUnsafePath = errors.New("unsafe state file path")
	// ErrStateTooLarge is returned when the state file exceeds maxStateFileSize.
	ErrStateTooLarge = errors.New("state file exceeds maximum allowed size")
	// ErrInsecurePermissions is returned when an existing state file is group/world accessible.
	ErrInsecurePermissions = errors.New("state file permissions are too permissive (expected 0600)")
)

// statePayload is the JSON schema written to disk.
type statePayload struct {
	Version  int               `json:"version"`
	Machines []machine.Machine `json:"machines"`
}

// Store manages atomic JSON persistence of registered machines.
type Store struct {
	path string
	mu   sync.Mutex
}

// NewStore creates a Store targeting the given JSON file path.
func NewStore(path string) (*Store, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return nil, errors.New("state file path must not be empty")
	}
	return &Store{path: clean}, nil
}

// Path returns the configured state file path.
func (s *Store) Path() string {
	return s.path
}

// Save snapshots the registry's machines and writes them atomically with 0600 permissions.
func (s *Store) Save(reg *registry.Registry) error {
	if reg == nil {
		return errors.New("registry must not be nil")
	}
	machines := reg.List()
	return s.SaveMachines(machines)
}

// SaveMachines atomically writes the provided machine slice to disk.
func (s *Store) SaveMachines(machines []machine.Machine) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if machines == nil {
		machines = []machine.Machine{}
	}
	payload := statePayload{
		Version:  1,
		Machines: machines,
	}

	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("create state directory %q: %w", dir, err)
	}

	if info, err := os.Lstat(s.path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %q is not a regular file", ErrUnsafePath, s.path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat state file %q: %w", s.path, err)
	}

	tmp, err := os.CreateTemp(dir, ".wiredns-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(stateFileMode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp state file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("rename state file into place: %w", err)
	}
	cleanup = false
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	d, err := os.Open(dir) // #nosec G304 -- internal state directory
	if err != nil {
		return
	}
	defer func() { _ = d.Close() }()
	_ = d.Sync()
}

// LoadAndRestore reads persisted machines from disk and restores them into reg.
// If the state file does not exist, it returns 0, nil.
func (s *Store) LoadAndRestore(reg *registry.Registry) (int, error) {
	if reg == nil {
		return 0, errors.New("registry must not be nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	info, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("stat state file %q: %w", s.path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: %q is not a regular file", ErrUnsafePath, s.path)
	}
	if info.Mode().Perm()&0077 != 0 {
		return 0, fmt.Errorf("%w: %04o", ErrInsecurePermissions, info.Mode().Perm())
	}
	if info.Size() > maxStateFileSize {
		return 0, fmt.Errorf("%w: %d bytes", ErrStateTooLarge, info.Size())
	}

	f, err := os.Open(s.path)
	if err != nil {
		return 0, fmt.Errorf("open state file %q: %w", s.path, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxStateFileSize+1))
	if err != nil {
		return 0, fmt.Errorf("read state file %q: %w", s.path, err)
	}
	if int64(len(data)) > maxStateFileSize {
		return 0, ErrStateTooLarge
	}

	if len(bytes.TrimSpace(data)) == 0 {
		return 0, fmt.Errorf("state file %q is empty/corrupted", s.path)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var payload statePayload
	if err := dec.Decode(&payload); err != nil {
		return 0, fmt.Errorf("parse state file %q: %w", s.path, err)
	}
	if dec.More() {
		return 0, fmt.Errorf("parse state file %q: unexpected trailing JSON data", s.path)
	}

	restored := 0
	for i, m := range payload.Machines {
		if _, err := reg.RegisterExisting(m); err != nil {
			return restored, fmt.Errorf("restore machine[%d] (%s): %w", i, m.ID, err)
		}
		restored++
	}
	return restored, nil
}
