package db_test

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/sudabon/whiteknight/internal/db"
)

func TestMigrationsInvestigation(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewEmptyDB(t)

	tables := []string{
		"investigation_models",
		"static_analysis_runs",
		"static_routes",
		"investigation_warnings",
		"candidates",
	}

	assertTablesExist := func(want bool) {
		t.Helper()
		for _, tbl := range tables {
			var exists bool
			if err := pool.QueryRow(ctx, `SELECT to_regclass('public.' || $1) IS NOT NULL`, tbl).Scan(&exists); err != nil {
				t.Fatalf("check table %s: %v", tbl, err)
			}
			if exists != want {
				t.Fatalf("table %s exists = %t, want %t", tbl, exists, want)
			}
		}
	}

	// 1. Up: apply all embedded migrations.
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("initial Migrate: %v", err)
	}
	assertTablesExist(true)

	// 2. Down: roll back the investigation migration.
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { _ = sqlDB.Close() })

	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		sqlDB,
		os.DirFS("migrations"),
		goose.WithAllowOutofOrder(true),
	)
	if err != nil {
		t.Fatalf("new goose provider: %v", err)
	}
	if _, err := provider.DownTo(ctx, 20261205000005); err != nil {
		t.Fatalf("goose DownTo: %v", err)
	}
	assertTablesExist(false)

	// 3. Up again: re-apply embedded migrations.
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("re-apply Migrate: %v", err)
	}
	assertTablesExist(true)
}
