package intake

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/blob"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/intake/intaketest"
	"github.com/sudabon/whiteknight/internal/project"
)

func TestCommit(t *testing.T) {
	pool := intakeTestDB(t)
	zipBytes := intaketest.Zip(t, map[string]string{"repo-main/first": "one", "repo-main/second": "two"})
	api := "\ufeff" + `{"openapi":"3.1.0"}`
	t.Run("published once", func(t *testing.T) {
		svc, local, _ := newStorageService(t)
		staged := readyStaged(t, svc, zipBytes, api)
		id, err := storeProject(t, pool, staged, nil)
		if err != nil {
			t.Fatal(err)
		}
		staged.Finalize()
		assertEmptyStaging(t, svc)
		file := filepath.Join(svc.config.SourcesDir, id.String(), "repo-main", "first")
		assertMode(t, file, fileMode)
		var sourceSize, apiSize, total int64
		var count int
		var zipSHA, apiSHA []byte
		var format, version string
		err = pool.QueryRow(t.Context(), `SELECT source_size_bytes, openapi_size_bytes, source_file_count,
			source_extracted_bytes, source_sha256, openapi_sha256, openapi_format, openapi_version
			FROM project_sources WHERE project_id = $1`, id).
			Scan(&sourceSize, &apiSize, &count, &total, &zipSHA, &apiSHA, &format, &version)
		if err != nil || count != 2 || total != 6 || format != "json" || version != "3.1.0" {
			t.Fatalf("record = %d files, %d bytes, %s %s, %v", count, total, format, version, err)
		}
		for _, expected := range []struct {
			key  string
			data []byte
			size int64
			sha  []byte
		}{{"source.zip", zipBytes, sourceSize, zipSHA}, {"openapi.json", []byte(api), apiSize, apiSHA}} {
			key := blobDirectory(id) + "/" + expected.key
			info, err := local.Stat(t.Context(), key)
			if err != nil || info.Size != expected.size || info.SHA256 != hex.EncodeToString(expected.sha) {
				t.Fatalf("blob %s differs from record: %+v, %v", expected.key, info, err)
			}
			reader, err := local.Open(t.Context(), key)
			assertOriginal(t, reader, err, expected.data)
		}
	})
	t.Run("put fails after creating a blob", func(t *testing.T) {
		svc, local, blobRoot := newStorageService(t)
		svc.blobs = failingPut{LocalFS: local}
		rootBefore, blobBefore := treePaths(t, svc.config.SourcesDir), treePaths(t, blobRoot)
		staged := readyStaged(t, svc, zipBytes, api)
		id, err := storeProject(t, pool, staged, nil)
		if !errors.Is(err, errPutFailed) {
			t.Fatalf("expected Put failure, got %v", err)
		}
		staged.Abort(t.Context())
		staged.Abort(t.Context())
		assertUnregistered(t, pool, id)
		assertSamePaths(t, svc.config.SourcesDir, rootBefore)
		assertSamePaths(t, blobRoot, blobBefore)
	})
	t.Run("database commit fails", func(t *testing.T) {
		_, err := pool.Exec(t.Context(), `CREATE TABLE intake_commit_test (
			project_id uuid REFERENCES projects(id) DEFERRABLE INITIALLY DEFERRED
		)`)
		if err != nil {
			t.Fatal(err)
		}
		svc, _, blobRoot := newStorageService(t)
		rootBefore, blobBefore := treePaths(t, svc.config.SourcesDir), treePaths(t, blobRoot)
		staged := readyStaged(t, svc, zipBytes, api)
		id, err := storeProject(t, pool, staged, func(ctx context.Context, tx pgx.Tx) error {
			_, insertErr := tx.Exec(ctx, `INSERT INTO intake_commit_test VALUES ($1)`, uuid.New())
			return insertErr
		})
		if err == nil || !strings.Contains(err.Error(), "commit tx") {
			t.Fatalf("expected deferred constraint to fail at commit, got %v", err)
		}
		staged.Abort(t.Context())
		assertUnregistered(t, pool, id)
		assertSamePaths(t, svc.config.SourcesDir, rootBefore)
		assertSamePaths(t, blobRoot, blobBefore)
	})
	t.Run("existing directory retained", func(t *testing.T) {
		svc, _, _ := newStorageService(t)
		id := uuid.New()
		target := filepath.Join(svc.config.SourcesDir, id.String())
		if err := os.Mkdir(target, dirMode); err != nil {
			t.Fatal(err)
		}
		staged := readyStaged(t, svc, zipBytes, api)
		// An existing target is rejected before any database or BlobStore write.
		err := staged.Commit(t.Context(), nil, id)
		if err == nil {
			t.Fatal("Commit succeeded with an existing destination")
		}
		staged.Abort(t.Context())
		assertMode(t, target, dirMode)
		assertEmptyStaging(t, svc)
	})
}

func TestSources(t *testing.T) {
	pool := intakeTestDB(t)
	svc, _, _ := newStorageService(t)
	sources := svc.Sources(pool)
	for _, text := range []string{"alpha", "beta"} {
		data := intaketest.Zip(t, map[string]string{"repo-main/text": text})
		api := []byte("openapi: 3.0.3\ninfo: " + text + "\n")
		staged := readyStaged(t, svc, data, string(api))
		id, err := storeProject(t, pool, staged, nil)
		if err != nil {
			t.Fatal(err)
		}
		staged.Finalize()
		source, err := sources.Get(t.Context(), id.String())
		if err != nil || source.Dir != filepath.Join(svc.config.SourcesDir, id.String()) || source.SourceSHA256 != sha256.Sum256(data) || source.OpenAPISHA256 != sha256.Sum256(api) {
			t.Fatalf("source for %s = %+v, %v", id, source, err)
		}
		r, err := sources.OpenSourceZip(t.Context(), id.String())
		assertOriginal(t, r, err, data)
		r, err = sources.OpenOpenAPI(t.Context(), id.String())
		assertOriginal(t, r, err, api)
	}
	unregistered := uuid.New()
	insertTestProject(t, pool, unregistered)
	for _, id := range []string{uuid.NewString(), unregistered.String(), "../another-project"} {
		if _, err := sources.Get(t.Context(), id); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%q) = %v", id, err)
		}
		for _, open := range []func(context.Context, string) (io.ReadCloser, error){sources.OpenSourceZip, sources.OpenOpenAPI} {
			if reader, err := open(t.Context(), id); reader != nil || !errors.Is(err, ErrNotFound) {
				t.Errorf("open unregistered source %q returned %v, %v", id, reader, err)
			}
		}
	}
}

func TestReconcile(t *testing.T) {
	pool := intakeTestDB(t)
	svc, local, blobRoot := newStorageService(t)
	var logs bytes.Buffer
	svc.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	data := intaketest.Zip(t, map[string]string{"repo-main/text": "valid"})
	staged := readyStaged(t, svc, data, minimalOpenAPI)
	valid, err := storeProject(t, pool, staged, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a committed project whose process exited before Finalize.
	missing := readyStaged(t, svc, data, minimalOpenAPI)
	missingID, err := storeProject(t, pool, missing, nil)
	if err != nil {
		t.Fatal(err)
	}
	missing.Finalize()
	if err := os.RemoveAll(filepath.Join(svc.config.SourcesDir, missingID.String())); err != nil {
		t.Fatal(err)
	}
	orphan := uuid.New()
	orphanTree := filepath.Join(svc.config.SourcesDir, orphan.String())
	other := filepath.Join(svc.config.SourcesDir, "operator-data")
	for _, dir := range []string{orphanTree, other} {
		if err := os.Mkdir(dir, dirMode); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"source.zip", "openapi.yaml", "openapi.json"} {
		if _, err := local.Put(t.Context(), blobDirectory(orphan)+"/"+name, strings.NewReader("orphan")); err != nil {
			t.Fatal(err)
		}
	}
	interrupted := filepath.Join(blobRoot, blobDirectory(orphan), ".tmp-0123456789abcdef01234567")
	if err := os.WriteFile(interrupted, []byte("interrupted"), fileMode); err != nil {
		t.Fatal(err)
	}
	if err := svc.Reconcile(t.Context(), pool); err != nil {
		t.Fatal(err)
	}
	assertEmptyStaging(t, svc)
	for _, obsolete := range []string{orphanTree, filepath.Dir(interrupted)} {
		if _, err := os.Lstat(obsolete); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("orphan remains at %s: %v", obsolete, err)
		}
	}
	assertMode(t, other, dirMode)
	assertMode(t, filepath.Join(svc.config.SourcesDir, valid.String(), "repo-main", "text"), fileMode)
	for _, id := range []uuid.UUID{valid, missingID} {
		if _, err := local.Stat(t.Context(), blobDirectory(id)+"/source.zip"); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(logs.String(), missingID.String()) || !strings.Contains(logs.String(), `"level":"ERROR"`) {
		t.Fatalf("missing directory was not logged: %s", logs.String())
	}
}

func newStorageService(t *testing.T) (*Service, *blob.LocalFS, string) {
	t.Helper()
	root := t.TempDir()
	store, err := blob.NewLocalFS(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc, err := New(testConfig(t), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	return svc, store, root
}

func readyStaged(t *testing.T, svc *Service, data []byte, openAPI string) *Staged {
	t.Helper()
	staged, err := svc.Prepare(t.Context(), stagedUpload(t, svc, data, openAPI))
	if err != nil {
		t.Fatal(err)
	}
	return staged.(*Staged) //nolint:errcheck // Prepare returns *Staged on success.
}

func storeProject(t *testing.T, pool *pgxpool.Pool, staged *Staged, beforeCommit func(context.Context, pgx.Tx) error) (uuid.UUID, error) {
	t.Helper()
	var id uuid.UUID
	err := db.WithTx(t.Context(), pool, func(ctx context.Context, tx pgx.Tx) error {
		_, err := project.NewService(pool).CreateTx(ctx, tx, project.Metadata{
			Name: "intake", StartURL: "https://api.example.test", RateLimitRPS: 1, MaxConcurrency: 1, RequestTimeoutSeconds: 1,
		}, "tester", func(ctx context.Context, tx pgx.Tx, projectID uuid.UUID) error {
			id = projectID
			return staged.Commit(ctx, tx, id)
		})
		if err == nil && beforeCommit != nil {
			return beforeCommit(ctx, tx)
		}
		return err
	})
	return id, err
}

func assertUnregistered(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) {
	t.Helper()
	var registered bool
	err := pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)
		OR EXISTS (SELECT 1 FROM project_sources WHERE project_id = $1)`, id).Scan(&registered)
	if err != nil || registered || id == uuid.Nil {
		t.Fatalf("project %s registered = %t, %v", id, registered, err)
	}
}

func assertSamePaths(t *testing.T, root string, want []string) {
	t.Helper()
	if got := treePaths(t, root); !reflect.DeepEqual(got, want) {
		t.Fatalf("paths under %s = %v, want %v", root, got, want)
	}
}

func assertOriginal(t *testing.T, r io.ReadCloser, err error, want []byte) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	data, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(data, want) {
		t.Fatalf("original differs: %v", err)
	}
}

var errPutFailed = errors.New("simulated Put failure")

type failingPut struct{ *blob.LocalFS }

func (p failingPut) Put(ctx context.Context, key string, r io.Reader) (blob.Info, error) {
	info, err := p.LocalFS.Put(ctx, key, r)
	if err == nil && strings.Contains(key, "/openapi.") {
		return blob.Info{}, errPutFailed
	}
	return info, err
}
