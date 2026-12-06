package report

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/db/dbtest"
)

var (
	sharedSuiteMu  sync.Mutex
	sharedSuite    *dbtest.Suite
	sharedSuiteErr error
)

func TestMain(m *testing.M) {
	code := m.Run()
	sharedSuiteMu.Lock()
	s := sharedSuite
	sharedSuiteMu.Unlock()
	if s != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := s.Close(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "close report dbtest suite: %v\n", err)
		}
		cancel()
	}
	os.Exit(code)
}

func startDBSuite(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	sharedSuiteMu.Lock()
	if sharedSuite == nil && sharedSuiteErr == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		sharedSuite, sharedSuiteErr = dbtest.NewSuite(ctx)
		cancel()
	}
	s, err := sharedSuite, sharedSuiteErr
	sharedSuiteMu.Unlock()
	if err != nil {
		t.Fatalf("start dbtest suite: %v", err)
	}
	return s.NewDB(t)
}
