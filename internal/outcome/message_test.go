package outcome

import (
	"strconv"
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

// QuoteValue bounds the escaped text, not only the raw value: a control
// byte escapes to four bytes, so 256 of them would fill an Event note. A cut
// never splits an escape sequence, so the excerpt still unquotes.
func TestQuoteValueBoundsTheEscapedExcerpt(t *testing.T) {
	for _, v := range []string{
		strings.Repeat("\x01", 256),
		strings.Repeat("\u00a0", 300),
		strings.Repeat("\xff", 300),
		strings.Repeat("\"\\", 200),
	} {
		got := QuoteValue(v)
		quoted, err := strconv.QuotedPrefix(got)
		if err != nil {
			t.Fatalf("QuoteValue(%d bytes) = %s: no quoted prefix: %v", len(v), got, err)
		}
		if len(quoted) > QuotedValueMaxBytes+2 {
			t.Errorf("QuoteValue(%d bytes) quotes %d bytes, want at most %d", len(v), len(quoted), QuotedValueMaxBytes+2)
		}
		excerpt, err := strconv.Unquote(quoted)
		if err != nil || !strings.HasPrefix(v, excerpt) {
			t.Errorf("QuoteValue(%d bytes) = %s: excerpt does not unquote to a prefix of the value (err %v)", len(v), got, err)
		}
		if want := strconv.Itoa(len(v)) + " bytes)"; !strings.HasSuffix(got, want) {
			t.Errorf("QuoteValue(%d bytes) = %s, want the full length %q", len(v), got, want)
		}
	}
}
