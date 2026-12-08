// Package builtin lists the Checks registered by the server.
package builtin

import (
	"fmt"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/bola"
	"github.com/sudabon/whiteknight/internal/checks/sqli"
	"github.com/sudabon/whiteknight/internal/config"
)

// All returns the built-in checks in this build.
func All(sqliCfg config.SQLi) ([]checks.Check, error) {
	sqliCheck, err := sqli.New(sqliCfg)
	if err != nil {
		return nil, fmt.Errorf("sqli check: %w", err)
	}
	return []checks.Check{bola.New(), sqliCheck}, nil
}
