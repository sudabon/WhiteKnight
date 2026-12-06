// Package builtin lists the Checks registered by the server.
package builtin

import (
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/bola"
)

// All returns the built-in checks in this build.
func All() []checks.Check { return []checks.Check{bola.New()} }
