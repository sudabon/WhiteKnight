package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateKey(t *testing.T) {
	cases := []struct {
		name    string
		key     string
		wantErr bool
	}{
		{name: "valid_project_source", key: "projects/550e8400-e29b-41d4-a716-446655440000/source.zip", wantErr: false},
		{name: "valid_single_segment", key: "report_1.json", wantErr: false},
		{name: "valid_max_512", key: strings.Repeat("a", 512), wantErr: false},
		{name: "reject_empty", key: "", wantErr: true},
		{name: "reject_parent_traversal", key: "../x", wantErr: true},
		{name: "reject_nested_traversal", key: "a/../b", wantErr: true},
		{name: "reject_absolute", key: "/abs", wantErr: true},
		{name: "reject_trailing_slash", key: "a/b/", wantErr: true},
		{name: "reject_double_slash", key: "a//b", wantErr: true},
		{name: "reject_uppercase", key: "projects/ABC/file.zip", wantErr: true},
		{name: "reject_513_chars", key: strings.Repeat("a", 513), wantErr: true},
		{name: "reject_dot_leading_segment", key: "projects/.hidden", wantErr: true},
		{name: "reject_space", key: "projects/my file.zip", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateKey(tc.key)
			if tc.wantErr && !errors.Is(err, ErrInvalidKey) {
				t.Errorf("ValidateKey(%q) = %v, want ErrInvalidKey", tc.key, err)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("ValidateKey(%q) unexpected error: %v", tc.key, err)
			}
		})
	}
}

func newTestLocalFS(t *testing.T) (*LocalFS, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "blobs")
	store, err := NewLocalFS(dir)
	if err != nil {
		t.Fatalf("NewLocalFS: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	return store, dir
}

func TestLocalFS_PutOpenStat(t *testing.T) {
	store, _ := newTestLocalFS(t)
	ctx := context.Background()

	payload := []byte("hello whiteknight blob payload")
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])
	key := "projects/550e8400-e29b-41d4-a716-446655440000/source.zip"

	info, err := store.Put(ctx, key, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if info.Size != int64(len(payload)) {
		t.Errorf("Put Info.Size = %d, want %d", info.Size, len(payload))
	}
	if info.SHA256 != wantHex {
		t.Errorf("Put Info.SHA256 = %q, want %q", info.SHA256, wantHex)
	}

	rc, err := store.Open(ctx, key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("Open content = %q, want %q", got, payload)
	}

	statInfo, err := store.Stat(ctx, key)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if statInfo != info {
		t.Errorf("Stat = %+v, want %+v", statInfo, info)
	}

	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Stat(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("Stat after Delete = %v, want ErrNotFound", err)
	}
}

func TestLocalFS_NoOverwrite(t *testing.T) {
	store, _ := newTestLocalFS(t)
	ctx := context.Background()
	key := "projects/p1/evidence.bin"

	if _, err := store.Put(ctx, key, strings.NewReader("first")); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	if _, err := store.Put(ctx, key, strings.NewReader("second")); !errors.Is(err, ErrExists) {
		t.Fatalf("second Put err = %v, want ErrExists", err)
	}

	rc, err := store.Open(ctx, key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "first" {
		t.Errorf("content overwritten: got %q, want first", got)
	}
}

func TestLocalFS_Permissions(t *testing.T) {
	store, rootDir := newTestLocalFS(t)
	ctx := context.Background()
	key := "projects/p1/sub/file.bin"

	if _, err := store.Put(ctx, key, strings.NewReader("data")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	for _, relDir := range []string{"projects", "projects/p1", "projects/p1/sub"} {
		fi, err := os.Stat(filepath.Join(rootDir, relDir))
		if err != nil {
			t.Fatalf("stat dir %s: %v", relDir, err)
		}
		if perm := fi.Mode().Perm(); perm != 0o700 {
			t.Errorf("dir %s perm = %o, want 0700", relDir, perm)
		}
	}

	fi, err := os.Stat(filepath.Join(rootDir, key))
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("file perm = %o, want 0600", perm)
	}
	if fi.Mode().Perm()&0o111 != 0 {
		t.Errorf("file has execute bits set: %o", fi.Mode().Perm())
	}
}

func TestLocalFS_SymlinkEscapeRejected(t *testing.T) {
	store, rootDir := newTestLocalFS(t)
	ctx := context.Background()

	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("outside-secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	linkPath := filepath.Join(rootDir, "escape.txt")
	if err := os.Symlink(outsideFile, linkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	if rc, err := store.Open(ctx, "escape.txt"); err == nil {
		_ = rc.Close()
		t.Fatal("Open succeeded through symlink escaping root")
	}
}

type failingReader struct {
	sent bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		n := copy(p, "partial-data")
		return n, nil
	}
	return 0, errors.New("simulated read failure")
}

func TestLocalFS_PartialWriteNotVisible(t *testing.T) {
	store, rootDir := newTestLocalFS(t)
	ctx := context.Background()
	key := "projects/p1/broken.zip"

	if _, err := store.Put(ctx, key, &failingReader{}); err == nil {
		t.Fatal("expected Put to fail on reader error")
	}

	if _, err := store.Stat(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Stat after failed Put = %v, want ErrNotFound", err)
	}

	// Ensure no leftover temp files remain in the target directory.
	entries, err := os.ReadDir(filepath.Join(rootDir, "projects/p1"))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected no leftover files after failed Put, got %d", len(entries))
	}
}
