package tui

import (
	"strings"
	"testing"
)

func TestSanitizeTerminalText(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "desktop.wiredns", "desktop.wiredns"},
		{"csi color", "host\x1b[31mred\x1b[0m", "hostred"},
		{"osc title", "ok\x1b]0;pwned\x07text", "oktext"},
		{"control chars", "a\r\nb\x00c\x7fd", "abcd"},
		{"unicode preserved", "node-東京-α", "node-東京-α"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeTerminalText(tc.in)
			if got != tc.want {
				t.Fatalf("SanitizeTerminalText(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestEventLogSanitizesUntrustedMessages(t *testing.T) {
	ev := NewEventLog(10)
	ev.Add(LevelWarn, "wg\x1b[31m", "bad\x1b[2Jmsg\r\n")
	snap := ev.Snapshot()
	if len(snap) != 1 {
		t.Fatal("expected 1 event")
	}
	if strings.ContainsRune(snap[0].Message, '\x1b') || strings.ContainsRune(snap[0].Source, '\x1b') {
		t.Fatalf("escape sequence survived sanitization: %+v", snap[0])
	}
}
