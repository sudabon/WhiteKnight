package db_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/db/dbtest"
)

var testSuite *dbtest.Suite

func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	suite, err := dbtest.NewSuite(ctx)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to start dbtest suite: %v\n", err)
		os.Exit(1)
	}
	testSuite = suite

	code := m.Run()

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	_ = suite.Close(closeCtx)
	closeCancel()

	os.Exit(code)
}

func TestHelper_IsolatedDatabases(t *testing.T) {
	ctx := context.Background()

	poolA, _ := testSuite.NewDB(t)
	poolB, _ := testSuite.NewDB(t)

	if _, err := poolA.Exec(ctx, `CREATE TABLE iso_check (id INT PRIMARY KEY)`); err != nil {
		t.Fatalf("create table in A: %v", err)
	}
	if _, err := poolA.Exec(ctx, `INSERT INTO iso_check (id) VALUES (42)`); err != nil {
		t.Fatalf("insert into A: %v", err)
	}

	var exists bool
	err := poolB.QueryRow(ctx, `SELECT to_regclass('public.iso_check') IS NOT NULL`).Scan(&exists)
	if err != nil {
		t.Fatalf("check table in B: %v", err)
	}
	if exists {
		t.Fatal("table created in database A leaked into database B")
	}

	// Verify WK_TEST_DATABASE_URL path against the running Postgres instance.
	t.Run("WK_TEST_DATABASE_URL", func(t *testing.T) {
		t.Setenv("WK_TEST_DATABASE_URL", testSuite.BaseURL())
		envSuite, err := dbtest.NewSuite(ctx)
		if err != nil {
			t.Fatalf("NewSuite with WK_TEST_DATABASE_URL: %v", err)
		}
		t.Cleanup(func() {
			_ = envSuite.Close(context.Background())
		})

		p1, _ := envSuite.NewDB(t)
		p2, _ := envSuite.NewDB(t)
		if _, err := p1.Exec(ctx, `CREATE TABLE env_iso (v TEXT)`); err != nil {
			t.Fatalf("create table in env p1: %v", err)
		}
		var envExists bool
		if err := p2.QueryRow(ctx, `SELECT to_regclass('public.env_iso') IS NOT NULL`).Scan(&envExists); err != nil {
			t.Fatalf("check table in env p2: %v", err)
		}
		if envExists {
			t.Fatal("table created in env p1 leaked into env p2")
		}
	})
}

func TestWithTx_RollbackRunsCompensationOnly(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)

	if _, err := pool.Exec(ctx, `CREATE TABLE tx_test (id INT PRIMARY KEY)`); err != nil {
		t.Fatalf("create table: %v", err)
	}

	var events []string
	boom := errors.New("boom")

	err := db.WithTx(ctx, pool, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tx_test (id) VALUES (1)`); err != nil {
			return err
		}
		if err := db.OnRollback(ctx, func() { events = append(events, "rb1") }); err != nil {
			return err
		}
		if err := db.OnRollback(ctx, func() { events = append(events, "rb2") }); err != nil {
			return err
		}
		if err := db.AfterCommit(ctx, func() { events = append(events, "commit") }); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("WithTx err = %v, want boom", err)
	}

	var count int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM tx_test`).Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if count != 0 {
		t.Errorf("row count = %d, want 0 after rollback", count)
	}

	wantEvents := []string{"rb2", "rb1"}
	if !slices.Equal(events, wantEvents) {
		t.Errorf("events = %v, want %v", events, wantEvents)
	}
}

func TestWithTx_CommitRunsAfterCommitOnly(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)

	if _, err := pool.Exec(ctx, `CREATE TABLE tx_test (id INT PRIMARY KEY)`); err != nil {
		t.Fatalf("create table: %v", err)
	}

	var events []string

	err := db.WithTx(ctx, pool, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tx_test (id) VALUES (1)`); err != nil {
			return err
		}
		if err := db.OnRollback(ctx, func() { events = append(events, "rb") }); err != nil {
			return err
		}
		if err := db.AfterCommit(ctx, func() { events = append(events, "c1") }); err != nil {
			return err
		}
		if err := db.AfterCommit(ctx, func() { events = append(events, "c2") }); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx unexpected error: %v", err)
	}

	var count int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM tx_test`).Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if count != 1 {
		t.Errorf("row count = %d, want 1 after commit", count)
	}

	wantEvents := []string{"c1", "c2"}
	if !slices.Equal(events, wantEvents) {
		t.Errorf("events = %v, want %v", events, wantEvents)
	}
}

func TestMigrate_IdempotentOutOfOrderAndConcurrent(t *testing.T) {
	ctx := context.Background()

	t.Run("idempotent_and_out_of_order", func(t *testing.T) {
		pool, _ := testSuite.NewEmptyDB(t)

		m2 := &fstest.MapFile{
			Data: []byte("-- +goose Up\nCREATE TABLE m_second (id INT PRIMARY KEY);\n-- +goose Down\nDROP TABLE m_second;\n"),
		}
		m1 := &fstest.MapFile{
			Data: []byte("-- +goose Up\nCREATE TABLE m_first (id INT PRIMARY KEY);\n-- +goose Down\nDROP TABLE m_first;\n"),
		}

		fs1 := fstest.MapFS{
			"20260102000000_create_second.sql": m2,
		}
		if err := db.MigrateFS(ctx, pool, fs1); err != nil {
			t.Fatalf("first MigrateFS: %v", err)
		}
		// Run a second time: must be a no-op without error.
		if err := db.MigrateFS(ctx, pool, fs1); err != nil {
			t.Fatalf("second MigrateFS: %v", err)
		}

		// Add an older timestamp migration and apply again.
		fs2 := fstest.MapFS{
			"20260101000000_create_first.sql":  m1,
			"20260102000000_create_second.sql": m2,
		}
		if err := db.MigrateFS(ctx, pool, fs2); err != nil {
			t.Fatalf("out-of-order MigrateFS: %v", err)
		}

		var firstExists, secondExists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('public.m_first') IS NOT NULL, to_regclass('public.m_second') IS NOT NULL`).Scan(&firstExists, &secondExists); err != nil {
			t.Fatalf("check tables: %v", err)
		}
		if !firstExists || !secondExists {
			t.Fatalf("expected both tables to exist: first=%v second=%v", firstExists, secondExists)
		}
	})

	t.Run("concurrent_session_lock", func(t *testing.T) {
		pool, _ := testSuite.NewEmptyDB(t)

		fsys := fstest.MapFS{
			"20260101000000_one.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nCREATE TABLE c_one (id INT PRIMARY KEY);\n-- +goose Down\nDROP TABLE c_one;\n"),
			},
			"20260102000000_two.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nCREATE TABLE c_two (id INT PRIMARY KEY);\n-- +goose Down\nDROP TABLE c_two;\n"),
			},
		}

		var wg sync.WaitGroup
		errs := make(chan error, 2)
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- db.MigrateFS(ctx, pool, fsys)
			}()
		}
		wg.Wait()
		close(errs)

		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent MigrateFS failed: %v", err)
			}
		}
	})
}
