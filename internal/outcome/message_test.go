package outcome

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateMessage(t *testing.T) {
	cases := []struct {
		in    string
		limit int
		want  string
	}{
		{"short", 10, "short"},
		{"exactly10!", 10, "exactly10!"},
		{"abcdefghijk", 10, "abcdefg..."},
		// A cut inside a multi-byte rune backs off to the rune start.
		{"abcéfgh", 7, "abc..."},
		{"abcéfgh", 8, "abcéfgh"},
	}
	for _, tc := range cases {
		if got := TruncateMessage(tc.in, tc.limit); got != tc.want {
			t.Errorf("TruncateMessage(%q, %d) = %q, want %q", tc.in, tc.limit, got, tc.want)
		}
	}
	long := strings.Repeat("é", ConditionMessageMaxBytes)
	got := ConditionMessage(long)
	if len(got) > ConditionMessageMaxBytes || !utf8.ValidString(got) || !strings.HasSuffix(got, "...") {
		t.Errorf("ConditionMessage: %d bytes, valid UTF-8 %v", len(got), utf8.ValidString(got))
	}
	if got := EventNote(long); len(got) > EventNoteMaxBytes || !utf8.ValidString(got) {
		t.Errorf("EventNote: %d bytes, valid UTF-8 %v", len(got), utf8.ValidString(got))
	}
	if got := ConditionMessage("denied"); got != "denied" {
		t.Errorf("ConditionMessage(short) = %q", got)
	}
}

func TestQuoteValue(t *testing.T) {
	if got := QuoteValue("spiffe://a/x"); got != `"spiffe://a/x"` {
		t.Errorf("QuoteValue(short) = %s", got)
	}
	long := "spiffe://a/" + strings.Repeat("x", 33000)
	got := QuoteValue(long)
	if len(got) > QuotedValueMaxBytes+64 {
		t.Errorf("QuoteValue(long) is %d bytes, want at most about %d", len(got), QuotedValueMaxBytes)
	}
	if !strings.HasPrefix(got, `"spiffe://a/xxx`) || !strings.Contains(got, "33011 bytes") {
		t.Errorf("QuoteValue(long) = %s, want the start of the value and its length", got)
	}
}
