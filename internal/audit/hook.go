package audit

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/project"
)

// NewTransitionHook returns a project.TransitionHook that records every project
// state transition as a state_transition event in the transition's own
// transaction. A record failure rolls the transition back.
func NewTransitionHook(rec *Recorder) project.TransitionHook {
	return project.TransitionHookFunc(func(ctx context.Context, tx pgx.Tx, tr project.Transition) error {
		in := StateTransitionInput{
			ProjectID:  tr.ProjectID,
			Actor:      transitionActor(tr.Actor),
			OccurredAt: tr.At.Time(),
			To:         string(tr.To),
			Reason:     tr.Reason,
		}
		if tr.From != nil {
			in.From = string(*tr.From)
		}
		if tr.Failure != nil {
			in.FailureCode = tr.Failure.Code
			in.FailureMessage = tr.Failure.Message
		}
		_, err := rec.RecordStateTransition(ctx, tx, in)
		return err
	})
}

func transitionActor(actor string) Actor {
	if actor == project.SystemActor {
		return System()
	}
	return Operator(actor)
}
