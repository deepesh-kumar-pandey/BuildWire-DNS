package wireguard

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestInspectorToolUnavailable(t *testing.T) {
	insp := NewInspectorWithRunner(
		func(ctx context.Context, name string, args ...string) ([]byte, error) {
			t.Fatal("runner should not be called when wg is unavailable")
			return nil, nil
		},
		func(file string) (string, error) {
			return "", errors.New("not found")
		},
	)

	if insp.IsAvailable() {
		t.Fatal("expected IsAvailable=false")
	}
	status, err := insp.Inspect(context.Background(), "wg0")
	if !errors.Is(err, ErrToolUnavailable) {
		t.Fatalf("expected ErrToolUnavailable, got %v", err)
	}
	if status.Available {
		t.Fatal("expected status.Available=false")
	}
}

func TestInspectorInvalidInterfaceAndContextCancel(t *testing.T) {
	insp := NewInspectorWithRunner(
		func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return nil, ctx.Err()
		},
		func(file string) (string, error) {
			return "/usr/bin/wg", nil
		},
	)

	if _, err := insp.Inspect(context.Background(), "wg0;whoami"); !errors.Is(err, ErrInvalidInterface) {
		t.Fatalf("expected ErrInvalidInterface, got %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := insp.Inspect(ctx, "wg0"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestInspectorParseDumpAndPeerMatch(t *testing.T) {
	sample := "privkey\tpubkeyIface\t51820\toff\n" +
		"peerKey1\t(none)\t203.0.113.10:51820\t10.10.0.2/32\t1700000000\t1024\t2048\t25\n" +
		"peerKey2\t(none)\t(none)\t10.10.0.3/32,10.10.0.4/32\t0\t0\t0\toff\n"

	insp := NewInspectorWithRunner(
		func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name != "wg" || len(args) != 3 || args[0] != "show" || args[1] != "wg0" || args[2] != "dump" {
				t.Fatalf("unexpected command: %s %v", name, args)
			}
			return []byte(sample), nil
		},
		func(file string) (string, error) {
			return "/usr/bin/wg", nil
		},
	)

	status, err := insp.Inspect(context.Background(), "wg0")
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	if !status.Available || status.ListenPort != 51820 || len(status.Peers) != 2 {
		t.Fatalf("unexpected status: %+v", status)
	}

	peer, ok := status.FindPeerForIP(netip.MustParseAddr("10.10.0.2"))
	if !ok || peer.PublicKey != "peerKey1" {
		t.Fatalf("expected peerKey1, got %+v (ok=%v)", peer, ok)
	}
	if _, ok := status.FindPeerForIP(netip.MustParseAddr("10.10.0.99")); ok {
		t.Fatal("expected no peer match for 10.10.0.99")
	}
}

func TestInspectorMalformedOutput(t *testing.T) {
	badOutputs := []string{
		"",
		"only-two\tfields",
		"priv\tpub\tnotaport\toff",
		"priv\tpub\t51820\toff\nbadpeer\tline",
		"priv\tpub\t51820\toff\npk\t(none)\t(none)\tbad-cidr\t0\t0\t0\toff",
	}
	for _, out := range badOutputs {
		if _, err := ParseDump("wg0", out); err == nil {
			t.Errorf("expected error for malformed output %q", out)
		}
	}
}
