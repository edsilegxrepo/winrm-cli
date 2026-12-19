package transport

import (
	"bytes"
	"unicode/utf8"
)

// LimitedBuffer retains up to Max bytes of written output while continuing to drain
// subsequent writes without error. Truncation snaps back to a valid UTF-8 rune boundary.
type LimitedBuffer struct {
	Buf       bytes.Buffer
	Max       int
	Truncated bool
}

func (l *LimitedBuffer) Write(p []byte) (int, error) {
	if l.Max <= 0 {
		return l.Buf.Write(p)
	}
	rem := l.Max - l.Buf.Len()
	if rem <= 0 {
		l.Truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		l.Truncated = true
		cut := rem
		// Walk back at most utf8.UTFMax bytes to the start of the trailing rune
		// sequence and drop it if incomplete. This stays O(1) for large writes.
		start := cut
		for start > 0 && cut-start < utf8.UTFMax && !utf8.RuneStart(p[start-1]) {
			start--
		}
		if start > 0 && cut-start < utf8.UTFMax {
			start--
			if !utf8.FullRune(p[start:cut]) {
				cut = start
			}
		}
		_, _ = l.Buf.Write(p[:cut])
		return len(p), nil
	}
	return l.Buf.Write(p)
}
