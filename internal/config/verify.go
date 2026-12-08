package config

import (
	"fmt"
	"time"
)

// Timeout bounds for per-candidate dynamic verification.
const (
	DefaultVerifyCandidateTimeout = 10 * time.Minute
	MinVerifyCandidateTimeout     = 1 * time.Second
	MaxVerifyCandidateTimeout     = 1 * time.Hour
)

// Verify holds runtime settings for dynamic verification.
type Verify struct {
	CandidateTimeout time.Duration
}

// DefaultVerify returns the default dynamic verification settings.
func DefaultVerify() Verify {
	return Verify{
		CandidateTimeout: DefaultVerifyCandidateTimeout,
	}
}

func loadVerify(get func(string) string) (Verify, error) {
	cfg := DefaultVerify()
	raw := get("WK_VERIFY_CANDIDATE_TIMEOUT")
	if raw == "" {
		return cfg, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < MinVerifyCandidateTimeout || d > MaxVerifyCandidateTimeout {
		return cfg, fmt.Errorf(
			"WK_VERIFY_CANDIDATE_TIMEOUT must be a duration between %s and %s",
			MinVerifyCandidateTimeout,
			MaxVerifyCandidateTimeout,
		)
	}
	cfg.CandidateTimeout = d
	return cfg, nil
}
