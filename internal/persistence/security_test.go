package persistence

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPersistenceRejectsSymlinkAndInsecurePerms(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	if err := os.WriteFile(target, []byte(`{"version":1,"machines":[]}`), 0600); err != nil {
		t.Fatal(err)
	}

	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Skipf("symlinks not supported in test env: %v", err)
	}

	linkStore, _ := NewStore(linkPath)
	if _, err := linkStore.LoadAndRestore(newTestReg(t)); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on symlink load, got %v", err)
	}
	if err := linkStore.Save(newTestReg(t)); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on symlink save, got %v", err)
	}

	// Overly permissive permissions (0644) must be rejected on load.
	permPath := filepath.Join(dir, "world.json")
	if err := os.WriteFile(permPath, []byte(`{"version":1,"machines":[]}`), 0644); err != nil { // #nosec G306 -- intentional test for insecure permissions
		t.Fatal(err)
	}
	permStore, _ := NewStore(permPath)
	if _, err := permStore.LoadAndRestore(newTestReg(t)); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions for 0644 file, got %v", err)
	}
}

func TestPersistenceRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	dir := t.TempDir()

	unknownPath := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(unknownPath, []byte(`{"version":1,"extra":true,"machines":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	s1, _ := NewStore(unknownPath)
	if _, err := s1.LoadAndRestore(newTestReg(t)); err == nil {
		t.Fatal("expected error for unknown JSON field")
	}

	trailingPath := filepath.Join(dir, "trailing.json")
	if err := os.WriteFile(trailingPath, []byte(`{"version":1,"machines":[]}{"extra":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	s2, _ := NewStore(trailingPath)
	if _, err := s2.LoadAndRestore(newTestReg(t)); err == nil {
		t.Fatal("expected error for trailing JSON data")
	}
}

func FuzzPersistenceDecode(f *testing.F) {
	f.Add([]byte(`{"version":1,"machines":[]}`))
	f.Add([]byte(`{"version":1,"machines":[{"id":"m1","hostname":"desktop","ip":"10.10.0.1","status":"connected"}]}`))
	f.Add([]byte(`{corrupt`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if int64(len(data)) > maxStateFileSize || len(bytes.TrimSpace(data)) == 0 {
			return
		}
		dir := t.TempDir()
		p := filepath.Join(dir, "fuzz.json")
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		s, _ := NewStore(p)
		_, _ = s.LoadAndRestore(newTestReg(t))
	})
}
