package outcome

import (
	"fmt"
	"strconv"
	"unicode/utf8"
)

// Size limits that the API server applies to the text the controller writes.
const (
	// ConditionMessageMaxBytes is the limit for metav1.Condition.Message. A
	// status write with a longer message fails, and the controller would
	// retry a terminal outcome.
	ConditionMessageMaxBytes = 32768
	// EventNoteMaxBytes is the limit for the note of an events.k8s.io/v1
	// Event. The API server refuses a longer note, and the event is lost.
	EventNoteMaxBytes = 1024
	// QuotedValueMaxBytes bounds a requested value that a denial quotes. A
	// requester controls the value, and its annotation can be far longer
	// than a condition message.
	QuotedValueMaxBytes = 256
)

// TruncateMessage cuts s to at most limit bytes, on a UTF-8 rune boundary,
// and ends a cut string with "...". limit must be at least 3.
func TruncateMessage(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit - len("...")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// ConditionMessage caps a terminal condition message at
// ConditionMessageMaxBytes. The controller applies it to every condition it
// writes, so that no denial text can make the status write fail.
func ConditionMessage(s string) string {
	return TruncateMessage(s, ConditionMessageMaxBytes)
}

// EventNote caps an event note at EventNoteMaxBytes.
func EventNote(s string) string {
	return TruncateMessage(s, EventNoteMaxBytes)
}

// QuoteValue quotes a requested value for a denial message, as %q does. A
// value longer than QuotedValueMaxBytes is cut, and the quote is followed by
// its full length, so the requester can still find the value.
func QuoteValue(v string) string {
	if len(v) <= QuotedValueMaxBytes {
		return strconv.Quote(v)
	}
	return fmt.Sprintf("%s (%d bytes)", strconv.Quote(TruncateMessage(v, QuotedValueMaxBytes)), len(v))
}
