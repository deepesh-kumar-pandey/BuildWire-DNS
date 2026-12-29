package wireguard

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWireGuardOversizedAndControlCharSanitization(t *testing.T) {
	oversized := strings.Repeat("a", maxOutputBytes+10)
	if _, err := ParseDump("wg0", oversized); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("expected ErrOutputTooLarge, got %v", err)
	}

	insp := NewInspectorWithRunner(
		func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return []byte(oversized), nil
		},
		func(file string) (string, error) { return "/usr/bin/wg", nil },
	)
	if _, err := insp.Inspect(context.Background(), "wg0"); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("expected ErrOutputTooLarge from Inspect, got %v", err)
	}

	// Control chars in peer endpoint/key are stripped.
	raw := "priv\tpub\x1b[31m\t51820\toff\n" +
		"peerKey\x1b[2J\t(none)\t1.2.3.4:51820\r\x07\t10.10.0.2/32\t0\t0\t0\toff\n"
	st, err := ParseDump("wg0", raw)
	if err != nil {
		t.Fatalf("ParseDump failed: %v", err)
	}
	if strings.ContainsRune(st.Peers[0].Endpoint, '\r') || strings.ContainsRune(st.Peers[0].Endpoint, '\x07') {
		t.Fatalf("expected control chars stripped from endpoint, got %q", st.Peers[0].Endpoint)
	}
}

func FuzzParseDump(f *testing.F) {
	f.Add("priv\tpub\t51820\toff\npk1\t(none)\t1.2.3.4:51820\t10.10.0.2/32\t0\t10\t20\t25\n")
	f.Add("")
	f.Add("bad\tline")

	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = ParseDump("wg0", raw)
	})
}
