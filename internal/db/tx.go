package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotInTx is returned when OnRollback or AfterCommit is called outside WithTx.
var ErrNotInTx = errors.New("db: transaction hook registered outside WithTx")

type txHooksKey struct{}

type txHooks struct {
	onRollback  []func()
	afterCommit []func()
}

// OnRollback registers fn to run if the enclosing WithTx transaction rolls back
// or fails to commit. Rollback callbacks execute in LIFO order.
func OnRollback(ctx context.Context, fn func()) error {
	if fn == nil {
		return nil
	}
	hooks, ok := ctx.Value(txHooksKey{}).(*txHooks)
	if !ok || hooks == nil {
		return ErrNotInTx
	}
	hooks.onRollback = append(hooks.onRollback, fn)
	return nil
}

// AfterCommit registers fn to run after the enclosing WithTx transaction commits
// successfully. AfterCommit callbacks execute in FIFO order.
func AfterCommit(ctx context.Context, fn func()) error {
	if fn == nil {
		return nil
	}
	hooks, ok := ctx.Value(txHooksKey{}).(*txHooks)
	if !ok || hooks == nil {
		return ErrNotInTx
	}
	hooks.afterCommit = append(hooks.afterCommit, fn)
	return nil
}

// WithTx executes fn inside a PostgreSQL transaction on pool.
// If fn returns an error or panics, or if Commit fails, the transaction is rolled back
// and any registered OnRollback callbacks run (AfterCommit callbacks do not run).
// If Commit succeeds, registered AfterCommit callbacks run (OnRollback callbacks do not run).
func WithTx(ctx context.Context, pool *pgxpool.Pool, fn func(ctx context.Context, tx pgx.Tx) error) (retErr error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}

	hooks := &txHooks{}
	txCtx := context.WithValue(ctx, txHooksKey{}, hooks)
	committed := false

	defer func() {
		if r := recover(); r != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			runRollbacks(hooks.onRollback)
			panic(r)
		}
		if !committed {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			runRollbacks(hooks.onRollback)
		}
	}()

	if err := fn(txCtx, tx); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	committed = true

	for _, cb := range hooks.afterCommit {
		cb()
	}
	return nil
}

func runRollbacks(cbs []func()) {
	for i := len(cbs) - 1; i >= 0; i-- {
		cbs[i]()
	}
}
