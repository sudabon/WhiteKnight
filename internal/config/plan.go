package config

import (
	"errors"
	"fmt"
	"time"
)

// Default timeout settings for verification planning and replanning.
const (
	DefaultPlanTimeout   = 10 * time.Second
	DefaultReplanTimeout = 60 * time.Second
)

// Plan holds timeout limits for verification plan generation and auth-context replanning.
type Plan struct {
	PlanTimeout   time.Duration
	ReplanTimeout time.Duration
}

// DefaultPlan returns the default verification planning timeout settings.
func DefaultPlan() Plan {
	return Plan{
		PlanTimeout:   DefaultPlanTimeout,
		ReplanTimeout: DefaultReplanTimeout,
	}
}

func loadPlan(get func(string) string) (Plan, error) {
	var errs []error
	cfg := DefaultPlan()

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

	positiveDuration("WK_PLAN_TIMEOUT", &cfg.PlanTimeout)
	positiveDuration("WK_REPLAN_TIMEOUT", &cfg.ReplanTimeout)

	return cfg, errors.Join(errs...)
}
