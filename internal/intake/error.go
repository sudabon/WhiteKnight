package intake

import (
	"fmt"
	"strconv"
	"unicode/utf8"
)

// Error is a validation failure safe to return to the operator.
type Error struct {
	Code       string
	Message    string
	Entry      string
	Limit      string
	LimitValue int64
}

func (e *Error) Error() string { return e.Message }

func entryError(code, name, reason string) *Error {
	entry := quoteEntry(name)
	return &Error{Code: code, Entry: entry, Message: fmt.Sprintf("zip entry %s %s", entry, reason)}
}

func limitError(code, entry, limit string, value int64) *Error {
	message := fmt.Sprintf("%s limit exceeded (configured value: %d)", limit, value)
	if entry != "" {
		entry = quoteEntry(entry)
		message = "zip entry " + entry + ": " + message
	}
	return &Error{Code: code, Message: message, Entry: entry, Limit: limit, LimitValue: value}
}

func quoteEntry(name string) string {
	const maxBytes = 256
	quoted := strconv.Quote(name)
	if len(quoted) <= maxBytes {
		return quoted
	}
	end := maxBytes - len("…\"")
	for !utf8.RuneStart(quoted[end]) {
		end--
	}
	return quoted[:end] + "…\""
}
