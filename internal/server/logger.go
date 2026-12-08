package server

import (
	"io"
	"log/slog"
	"os"
)

// NewLogger creates a JSON slog.Logger writing to w at the specified minimum level.
// If w is nil, logs are written to os.Stdout.
func NewLogger(w io.Writer, level slog.Level) *slog.Logger {
	if w == nil {
		w = os.Stdout
	}
	handler := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
	})
	return slog.New(handler)
}
