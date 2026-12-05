// Package dbtest provides isolated PostgreSQL test databases backed by
// testcontainers-go or WK_TEST_DATABASE_URL.
package dbtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/sudabon/whiteknight/internal/db"
)

const postgresImage = "postgres:16-alpine"

// Suite manages a single PostgreSQL server (either via testcontainers-go or
// WK_TEST_DATABASE_URL) and a migrated template database cloned for each test.
type Suite struct {
	baseURL      string
	templateName string
	container    testcontainers.Container

	mu sync.Mutex
}

// NewSuite starts a PostgreSQL container (or connects to WK_TEST_DATABASE_URL)
// and initializes a migrated template database.
func NewSuite(ctx context.Context) (*Suite, error) {
	s := &Suite{}

	if envURL := os.Getenv("WK_TEST_DATABASE_URL"); envURL != "" {
		s.baseURL = envURL
	} else {
		ctr, err := tcpostgres.Run(
			ctx,
			postgresImage,
			tcpostgres.WithDatabase("postgres"),
			tcpostgres.WithUsername("postgres"),
			tcpostgres.WithPassword("postgres"),
			tcpostgres.BasicWaitStrategies(),
		)
		if err != nil {
			return nil, fmt.Errorf("start postgres container: %w", err)
		}
		connStr, err := ctr.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			_ = testcontainers.TerminateContainer(ctr)
			return nil, fmt.Errorf("postgres connection string: %w", err)
		}
		s.container = ctr
		s.baseURL = connStr
	}

	tplName := "wk_tpl_" + randomHex(6)
	if err := s.createDatabase(ctx, tplName, ""); err != nil {
		_ = s.Close(ctx)
		return nil, fmt.Errorf("create template database: %w", err)
	}
	s.templateName = tplName

	tplURL, err := replaceDatabaseName(s.baseURL, tplName)
	if err != nil {
		_ = s.Close(ctx)
		return nil, err
	}
	tplPool, err := db.OpenPool(ctx, tplURL)
	if err != nil {
		_ = s.Close(ctx)
		return nil, fmt.Errorf("open template pool: %w", err)
	}
	if err := db.Migrate(ctx, tplPool); err != nil {
		tplPool.Close()
		_ = s.Close(ctx)
		return nil, fmt.Errorf("migrate template database: %w", err)
	}
	tplPool.Close()

	// Ensure no lingering sessions block CREATE DATABASE ... TEMPLATE.
	if err := s.terminateConnections(ctx, tplName); err != nil {
		_ = s.Close(ctx)
		return nil, err
	}

	return s, nil
}

// BaseURL returns the admin PostgreSQL connection URL used by the suite.
func (s *Suite) BaseURL() string {
	return s.baseURL
}

// NewDB creates an isolated database cloned from the migrated template database.
// The database and pool are automatically cleaned up when t finishes.
func (s *Suite) NewDB(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	return s.newDB(t, s.templateName)
}

// NewEmptyDB creates a fresh, unmigrated isolated database.
func (s *Suite) NewEmptyDB(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	return s.newDB(t, "")
}

func (s *Suite) newDB(t *testing.T, template string) (*pgxpool.Pool, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dbName := "wk_test_" + randomHex(8)

	s.mu.Lock()
	err := s.createDatabase(ctx, dbName, template)
	s.mu.Unlock()
	if err != nil {
		t.Fatalf("create test database %s: %v", dbName, err)
	}

	dbURL, err := replaceDatabaseName(s.baseURL, dbName)
	if err != nil {
		t.Fatalf("build test database url: %v", err)
	}

	pool, err := db.OpenPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("open test database pool: %v", err)
	}

	t.Cleanup(func() {
		pool.Close()
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer dropCancel()
		_ = s.dropDatabase(dropCtx, dbName)
	})

	return pool, dbURL
}

// Close drops the template database and terminates the container if started by this Suite.
func (s *Suite) Close(ctx context.Context) error {
	var firstErr error
	if s.templateName != "" && s.baseURL != "" {
		if err := s.dropDatabase(ctx, s.templateName); err != nil {
			firstErr = err
		}
		s.templateName = ""
	}
	if s.container != nil {
		if err := testcontainers.TerminateContainer(s.container); err != nil && firstErr == nil {
			firstErr = err
		}
		s.container = nil
	}
	return firstErr
}

func (s *Suite) createDatabase(ctx context.Context, name, template string) error {
	conn, err := pgx.Connect(ctx, s.baseURL)
	if err != nil {
		return err
	}
	defer func() {
		_ = conn.Close(ctx)
	}()

	ident := pgx.Identifier{name}.Sanitize()
	query := "CREATE DATABASE " + ident
	if template != "" {
		query += " TEMPLATE " + pgx.Identifier{template}.Sanitize()
	}
	_, err = conn.Exec(ctx, query)
	return err
}

func (s *Suite) dropDatabase(ctx context.Context, name string) error {
	conn, err := pgx.Connect(ctx, s.baseURL)
	if err != nil {
		return err
	}
	defer func() {
		_ = conn.Close(ctx)
	}()

	_, err = conn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
	return err
}

func (s *Suite) terminateConnections(ctx context.Context, dbName string) error {
	conn, err := pgx.Connect(ctx, s.baseURL)
	if err != nil {
		return err
	}
	defer func() {
		_ = conn.Close(ctx)
	}()

	_, err = conn.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, dbName)
	return err
}

func replaceDatabaseName(rawURL, dbName string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parse database url: %w", err)
	}
	u.Path = "/" + dbName
	return u.String(), nil
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b)
}
