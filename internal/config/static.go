package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Default settings for static analysis and candidate proposal.
const (
	DefaultSemgrepPath          = "semgrep"
	DefaultSemgrepMinVersion    = "1.99.0"
	DefaultStaticTimeout        = 10 * time.Minute
	DefaultStaticFileTimeout    = 30 * time.Second
	DefaultStaticMaxMemoryMB    = 2048
	DefaultStaticMaxOutputBytes = 64 << 20
	DefaultStaticMaxFileBytes   = 1 << 20
	DefaultStaticJobs           = 2
	DefaultProposeTimeout       = 2 * time.Minute
)

// StaticAnalysis holds runtime limits and tool configuration for static
// hotspot extraction and candidate proposal.
type StaticAnalysis struct {
	SemgrepPath          string
	SemgrepMinVersion    string
	StaticTimeout        time.Duration
	StaticFileTimeout    time.Duration
	StaticMaxMemoryMB    int
	StaticMaxOutputBytes int64
	StaticMaxFileBytes   int64
	StaticJobs           int
	ProposeTimeout       time.Duration
}

// DefaultStaticAnalysis returns the default static analysis settings.
func DefaultStaticAnalysis() StaticAnalysis {
	return StaticAnalysis{
		SemgrepPath:          DefaultSemgrepPath,
		SemgrepMinVersion:    DefaultSemgrepMinVersion,
		StaticTimeout:        DefaultStaticTimeout,
		StaticFileTimeout:    DefaultStaticFileTimeout,
		StaticMaxMemoryMB:    DefaultStaticMaxMemoryMB,
		StaticMaxOutputBytes: DefaultStaticMaxOutputBytes,
		StaticMaxFileBytes:   DefaultStaticMaxFileBytes,
		StaticJobs:           DefaultStaticJobs,
		ProposeTimeout:       DefaultProposeTimeout,
	}
}

// ValidateSemver checks that v is a strict MAJOR.MINOR.PATCH version with
// non-negative decimal components.
func ValidateSemver(v string) error {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return fmt.Errorf("invalid semver %q: expected MAJOR.MINOR.PATCH", v)
	}
	for _, p := range parts {
		if p == "" {
			return fmt.Errorf("invalid semver %q: empty version component", v)
		}
		for i := range len(p) {
			if p[i] < '0' || p[i] > '9' {
				return fmt.Errorf("invalid semver %q: non-numeric component %q", v, p)
			}
		}
		if _, err := strconv.Atoi(p); err != nil {
			return fmt.Errorf("invalid semver %q: %w", v, err)
		}
	}
	return nil
}

func loadStaticAnalysis(get func(string) string) (StaticAnalysis, error) {
	var errs []error
	cfg := DefaultStaticAnalysis()

	if raw := get("WK_SEMGREP_PATH"); raw != "" {
		cfg.SemgrepPath = raw
	}
	if raw := get("WK_SEMGREP_MIN_VERSION"); raw != "" {
		if err := ValidateSemver(raw); err != nil {
			errs = append(errs, fmt.Errorf("WK_SEMGREP_MIN_VERSION: %w", err))
		} else {
			cfg.SemgrepMinVersion = raw
		}
	}

	positiveDuration := func(name string, target *time.Duration) {
		raw := get(name)
		if raw == "" {
			return
		}
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("%s must be a positive duration", name))
			return
		}
		*target = d
	}
	positiveInt := func(name string, target *int) {
		raw := get(name)
		if raw == "" {
			return
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			errs = append(errs, fmt.Errorf("%s must be a positive integer", name))
			return
		}
		*target = n
	}
	positiveInt64 := func(name string, target *int64) {
		raw := get(name)
		if raw == "" {
			return
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			errs = append(errs, fmt.Errorf("%s must be a positive integer", name))
			return
		}
		*target = n
	}

	positiveDuration("WK_STATIC_TIMEOUT", &cfg.StaticTimeout)
	positiveDuration("WK_STATIC_FILE_TIMEOUT", &cfg.StaticFileTimeout)
	positiveInt("WK_STATIC_MAX_MEMORY_MB", &cfg.StaticMaxMemoryMB)
	positiveInt64("WK_STATIC_MAX_OUTPUT_BYTES", &cfg.StaticMaxOutputBytes)
	positiveInt64("WK_STATIC_MAX_FILE_BYTES", &cfg.StaticMaxFileBytes)
	positiveInt("WK_STATIC_JOBS", &cfg.StaticJobs)
	positiveDuration("WK_PROPOSE_TIMEOUT", &cfg.ProposeTimeout)

	return cfg, errors.Join(errs...)
}
