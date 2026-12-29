package tui

import (
	"strings"
	"unicode"
)

// SanitizeTerminalText strips ANSI/VT escape sequences and C0/C1 control characters
// while preserving valid printable ASCII and Unicode characters.
func SanitizeTerminalText(s string) string {
	var b strings.Builder
	b.Grow(len(s))

	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == 0x1b { // ESC
			if i+1 < len(runes) {
				next := runes[i+1]
				if next == '[' { // CSI sequence: ESC [ ... final byte (0x40..0x7E)
					i += 2
					for i < len(runes) && !(runes[i] >= 0x40 && runes[i] <= 0x7e) {
						i++
					}
					continue
				}
				if next == ']' { // OSC sequence: ESC ] ... BEL (0x07) or ST (ESC \)
					i += 2
					for i < len(runes) {
						if runes[i] == 0x07 {
							break
						}
						if runes[i] == 0x1b && i+1 < len(runes) && runes[i+1] == '\\' {
							i++
							break
						}
						i++
					}
					continue
				}
			}
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || !unicode.IsPrint(r) {
			if r == '\t' || r == ' ' {
				b.WriteRune(' ')
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
