package config

import (
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Default values for the Scope Gate (sender) and audit capture settings.
const (
	DefaultSenderMaxRetries      = 2
	DefaultSenderMaxRedirects    = 5
	DefaultAuditMaxBodyBytes     = 10 << 20
	DefaultSenderIdleConnTimeout = 30 * time.Second
)

// Sender configures the Scope Gate that sends every active request to diagnosis targets.
type Sender struct {
	// MaxRetries is the maximum number of retries for idempotent requests (WK_SENDER_MAX_RETRIES).
	MaxRetries int
	// MaxRedirects is the default hop limit when a caller opts into following redirects (WK_SENDER_MAX_REDIRECTS).
	MaxRedirects int
	// MaxBodyBytes caps the captured request and response bodies (WK_AUDIT_MAX_BODY_BYTES).
	MaxBodyBytes int64
	// IdleConnTimeout bounds how long pooled connections stay open (WK_SENDER_IDLE_CONN_TIMEOUT).
	IdleConnTimeout time.Duration
}

// DefaultSender returns the default Sender settings.
func DefaultSender() Sender {
	return Sender{
		MaxRetries:      DefaultSenderMaxRetries,
		MaxRedirects:    DefaultSenderMaxRedirects,
		MaxBodyBytes:    DefaultAuditMaxBodyBytes,
		IdleConnTimeout: DefaultSenderIdleConnTimeout,
	}
}

func loadSender(get func(string) string) (Sender, error) {
	var errs []error
	cfg := DefaultSender()

	intIn := func(name string, minValue, maxValue int, target *int) {
		raw := get(name)
		if raw == "" {
			return
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < minValue || n > maxValue {
			errs = append(errs, fmt.Errorf("%s must be an integer between %d and %d", name, minValue, maxValue))
			return
		}
		*target = n
	}
	intIn("WK_SENDER_MAX_RETRIES", 0, 10, &cfg.MaxRetries)
	intIn("WK_SENDER_MAX_REDIRECTS", 1, 20, &cfg.MaxRedirects)

	if raw := get("WK_AUDIT_MAX_BODY_BYTES"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			errs = append(errs, errors.New("WK_AUDIT_MAX_BODY_BYTES must be a positive integer"))
		} else {
			cfg.MaxBodyBytes = n
		}
	}
	if raw := get("WK_SENDER_IDLE_CONN_TIMEOUT"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			errs = append(errs, errors.New("WK_SENDER_IDLE_CONN_TIMEOUT must be a positive duration"))
		} else {
			cfg.IdleConnTimeout = d
		}
	}
	return cfg, errors.Join(errs...)
}
