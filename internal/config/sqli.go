package config

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Defaults and validation bounds for the SQLi Check.
const (
	DefaultSQLiTimeDelaySeconds = 3
	MinSQLiTimeDelaySeconds     = 1
	MaxSQLiTimeDelaySeconds     = 10

	DefaultSQLiTimingRounds = 3
	MinSQLiTimingRounds     = 2
	MaxSQLiTimingRounds     = 5

	DefaultSQLiBooleanRounds = 3
	MinSQLiBooleanRounds     = 2
	MaxSQLiBooleanRounds     = 5

	SQLiDialectPostgreSQL = "postgresql"
	SQLiDialectMySQL      = "mysql"
)

// SQLi holds runtime settings for the built-in SQL injection Check.
type SQLi struct {
	TimeDelaySeconds int
	TimingRounds     int
	BooleanRounds    int
	Dialects         []string
}

// DefaultSQLi returns the default SQLi Check settings.
func DefaultSQLi() SQLi {
	return SQLi{
		TimeDelaySeconds: DefaultSQLiTimeDelaySeconds,
		TimingRounds:     DefaultSQLiTimingRounds,
		BooleanRounds:    DefaultSQLiBooleanRounds,
		Dialects:         []string{SQLiDialectPostgreSQL, SQLiDialectMySQL},
	}
}

// Validate checks that all SQLi settings are within their allowed ranges.
func (c SQLi) Validate() error {
	var errs []error
	if c.TimeDelaySeconds < MinSQLiTimeDelaySeconds || c.TimeDelaySeconds > MaxSQLiTimeDelaySeconds {
		errs = append(errs, fmt.Errorf(
			"sqli_time_delay_seconds (WK_SQLI_TIME_DELAY_SECONDS) must be an integer between %d and %d (got %d)",
			MinSQLiTimeDelaySeconds, MaxSQLiTimeDelaySeconds, c.TimeDelaySeconds,
		))
	}
	if c.TimingRounds < MinSQLiTimingRounds || c.TimingRounds > MaxSQLiTimingRounds {
		errs = append(errs, fmt.Errorf(
			"sqli_timing_rounds (WK_SQLI_TIMING_ROUNDS) must be an integer between %d and %d (got %d)",
			MinSQLiTimingRounds, MaxSQLiTimingRounds, c.TimingRounds,
		))
	}
	if c.BooleanRounds < MinSQLiBooleanRounds || c.BooleanRounds > MaxSQLiBooleanRounds {
		errs = append(errs, fmt.Errorf(
			"sqli_boolean_rounds (WK_SQLI_BOOLEAN_ROUNDS) must be an integer between %d and %d (got %d)",
			MinSQLiBooleanRounds, MaxSQLiBooleanRounds, c.BooleanRounds,
		))
	}
	if _, err := CanonicalSQLiDialects(c.Dialects); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// CanonicalSQLiDialects validates dialects as a non-empty subset of
// {postgresql, mysql} and returns them in canonical order (postgresql, mysql).
func CanonicalSQLiDialects(dialects []string) ([]string, error) {
	if len(dialects) == 0 {
		return nil, fmt.Errorf(
			"sqli_dialects (WK_SQLI_DIALECTS) must be a non-empty subset of %s,%s",
			SQLiDialectPostgreSQL, SQLiDialectMySQL,
		)
	}
	var hasPG, hasMySQL bool
	for _, raw := range dialects {
		d := strings.ToLower(strings.TrimSpace(raw))
		switch d {
		case SQLiDialectPostgreSQL:
			hasPG = true
		case SQLiDialectMySQL:
			hasMySQL = true
		default:
			return nil, fmt.Errorf(
				"sqli_dialects (WK_SQLI_DIALECTS) contains unsupported dialect %q (allowed: %s,%s)",
				raw, SQLiDialectPostgreSQL, SQLiDialectMySQL,
			)
		}
	}
	out := make([]string, 0, 2)
	if hasPG {
		out = append(out, SQLiDialectPostgreSQL)
	}
	if hasMySQL {
		out = append(out, SQLiDialectMySQL)
	}
	return out, nil
}

// LoadSQLiFrom reads and validates SQLi Check settings from environment variables.
func LoadSQLiFrom(lookup func(string) (string, bool)) (SQLi, error) {
	var errs []error
	cfg := DefaultSQLi()

	parseBoundedInt := func(envKey, logicalKey string, minVal, maxVal int, target *int) {
		raw, ok := lookup(envKey)
		if !ok {
			return
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		n, err := strconv.Atoi(trimmed)
		if err != nil || n < minVal || n > maxVal {
			errs = append(errs, fmt.Errorf(
				"%s (%s) must be an integer between %d and %d",
				logicalKey, envKey, minVal, maxVal,
			))
			return
		}
		*target = n
	}

	parseBoundedInt(
		"WK_SQLI_TIME_DELAY_SECONDS", "sqli_time_delay_seconds",
		MinSQLiTimeDelaySeconds, MaxSQLiTimeDelaySeconds, &cfg.TimeDelaySeconds,
	)
	parseBoundedInt(
		"WK_SQLI_TIMING_ROUNDS", "sqli_timing_rounds",
		MinSQLiTimingRounds, MaxSQLiTimingRounds, &cfg.TimingRounds,
	)
	parseBoundedInt(
		"WK_SQLI_BOOLEAN_ROUNDS", "sqli_boolean_rounds",
		MinSQLiBooleanRounds, MaxSQLiBooleanRounds, &cfg.BooleanRounds,
	)

	if raw, ok := lookup("WK_SQLI_DIALECTS"); ok {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			errs = append(errs, fmt.Errorf(
				"sqli_dialects (WK_SQLI_DIALECTS) must be a non-empty subset of %s,%s",
				SQLiDialectPostgreSQL, SQLiDialectMySQL,
			))
		} else {
			parts := strings.Split(trimmed, ",")
			canonical, err := CanonicalSQLiDialects(parts)
			if err != nil {
				errs = append(errs, err)
			} else {
				cfg.Dialects = canonical
			}
		}
	} else {
		cfg.Dialects = slices.Clone(cfg.Dialects)
	}

	if len(errs) > 0 {
		return SQLi{}, errors.Join(errs...)
	}
	return cfg, nil
}
