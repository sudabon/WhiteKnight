package llm

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/project"
)

var purposePattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)

// ProjectSource looks up projects; *project.Repository satisfies it.
type ProjectSource interface {
	Get(ctx context.Context, id uuid.UUID) (*project.Project, error)
}

// validateShape checks a request without I/O. Messages and their contents
// never appear in the returned error.
func validateShape(req Request) error {
	invalid := func(format string, args ...any) error {
		return newError(KindInvalidRequest, fmt.Sprintf(format, args...), nil)
	}
	if !req.Stage.Valid() {
		return invalid("stage %q is not one of investigating, verifying, reporting", req.Stage)
	}
	if !purposePattern.MatchString(req.Purpose) {
		return invalid("purpose %q must match %s", req.Purpose, purposePattern)
	}
	if len(req.Messages) == 0 {
		return invalid("at least one message is required")
	}
	for i, m := range req.Messages {
		if !m.Role.valid() {
			return invalid("messages[%d].role %q is not one of system, user, assistant", i, m.Role)
		}
	}
	if req.MaxOutputTokens < 0 {
		return invalid("max output tokens must not be negative")
	}
	if t := req.Temperature; t != nil && (math.IsNaN(*t) || math.IsInf(*t, 0)) {
		return invalid("temperature must be a finite number")
	}
	return nil
}

// checkProject fails with invalid_request unless the project exists.
func checkProject(ctx context.Context, projects ProjectSource, id uuid.UUID) error {
	if id == uuid.Nil {
		return newError(KindInvalidRequest, "project id is required", nil)
	}
	_, err := projects.Get(ctx, id)
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return newError(KindCanceled, "call canceled before sending", ctx.Err())
	case errors.Is(err, project.ErrNotFound):
		return newError(KindInvalidRequest, fmt.Sprintf("project %s does not exist", id), nil)
	default:
		return newError(KindInvalidRequest, fmt.Sprintf("project %s could not be verified", id), err)
	}
}
