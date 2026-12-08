// Package ziptest builds bounded, synthetic ZIP fixtures for intake validation.
package ziptest

import (
	"archive/zip"
	"bytes"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/intake/intaketest"
)

const FileMarker = "unique_source_fixture_text"

type Entry struct {
	Name   string
	Data   string
	Mode   fs.FileMode
	Method uint16
	Raw    *RawHeader
}

type RawHeader struct {
	Flags uint16
	Size  uint64
	CRC   uint32
}

type Case struct {
	Name    string
	Failure string
	Entries []Entry
}

func Build(t testing.TB, entries ...Entry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, entry := range entries {
		header := zip.FileHeader{Name: entry.Name, Method: entry.Method}
		header.SetMode(entry.Mode)
		var dst io.Writer
		var err error
		if raw := entry.Raw; raw != nil {
			header.Flags, header.CRC32 = raw.Flags, raw.CRC
			header.CompressedSize64, header.UncompressedSize64 = uint64(len(entry.Data)), raw.Size
			dst, err = w.CreateRaw(&header)
		} else {
			dst, err = w.CreateHeader(&header)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(dst, entry.Data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Rejections lists fixtures that should fail before any extraction writes.
func Rejections() []Case {
	const unsafe, invalid, limit = "source_zip_unsafe_entry", "source_zip_invalid", "source_zip_limit_exceeded"
	entries := make([]Entry, 101)
	for i := range entries {
		entries[i] = Entry{Name: fmt.Sprintf("file-%03d", i)}
	}
	return []Case{
		{"parent", unsafe, []Entry{{Name: "../../evil.txt", Data: FileMarker}}},
		{"middle parent", unsafe, []Entry{{Name: "src/../file.txt"}}},
		{"absolute", unsafe, []Entry{{Name: "/synthetic-fixture.txt"}}},
		{"drive", unsafe, []Entry{{Name: "C:synthetic-fixture.txt"}}},
		{"backslash", unsafe, []Entry{{Name: `src\f.txt`}}},
		{"NUL", unsafe, []Entry{{Name: "nul\x00name"}}},
		{"invalid UTF-8", unsafe, []Entry{{Name: "name\xff.txt"}}},
		{"duplicate", unsafe, []Entry{{Name: "src/a"}, {Name: "src/a"}}},
		{"normalized duplicate", unsafe, []Entry{{Name: "src/a"}, {Name: "src/./a"}}},
		{"file before child", unsafe, []Entry{{Name: "src/a"}, {Name: "src/a/b"}}},
		{"child before file", unsafe, []Entry{{Name: "src/a/b"}, {Name: "src/a"}}},
		{"deep", unsafe, []Entry{{Name: strings.Repeat("d/", 65) + "f"}}},
		{"symbolic link", unsafe, []Entry{{Name: "link", Mode: fs.ModeSymlink, Data: "synthetic-target.txt"}}},
		{"character device type", unsafe, []Entry{{Name: "char", Mode: fs.ModeDevice | fs.ModeCharDevice}}},
		{"block device type", unsafe, []Entry{{Name: "block", Mode: fs.ModeDevice}}},
		{"FIFO type", unsafe, []Entry{{Name: "namedpipe", Mode: fs.ModeNamedPipe}}},
		{"socket type", unsafe, []Entry{{Name: "socket", Mode: fs.ModeSocket}}},
		{"encrypted flag", invalid, []Entry{{Name: "encrypted", Raw: &RawHeader{Flags: 1}}}},
		{"unsupported method", invalid, []Entry{{Name: "unsupported", Method: 12, Raw: &RawHeader{}}}},
		{"high ratio", limit, []Entry{{Name: "compressible", Data: strings.Repeat("a", (1<<20)+1), Method: zip.Deflate}}},
		{"entry count", limit, entries},
		{"empty", invalid, nil},
		{"directories only", invalid, []Entry{{Name: "repo-main/", Mode: fs.ModeDir | 0o755}}},
		{"directory with bytes", invalid, []Entry{{Name: "dir", Mode: fs.ModeDir, Data: "test", Raw: &RawHeader{Size: 4}}}},
	}
}

func ContentRejections() []Case {
	return []Case{
		{"incorrect CRC", "source_zip_invalid", []Entry{{Name: "file", Data: "test", Raw: &RawHeader{Size: 4, CRC: 1}}}},
		{"missing CRC", "source_zip_invalid", []Entry{{Name: "file", Data: "test", Raw: &RawHeader{Size: 4}}}},
		{"declared size too short", "source_zip_limit_exceeded", []Entry{{Name: "file", Data: "test data", Raw: &RawHeader{Size: 4, CRC: crc32.ChecksumIEEE([]byte("test data"))}}}},
	}
}

func Normal(t testing.TB) []Entry {
	t.Helper()
	nested := intaketest.Zip(t, map[string]string{"nested.txt": "nested data"})
	return []Entry{
		{Name: "repo-main/", Mode: fs.ModeDir | 0o755},
		{Name: "repo-main//./src/main.go", Data: "package main\n", Mode: 0o755, Method: zip.Deflate},
		{Name: "repo-main/src/tool", Data: "fixture", Mode: fs.ModeSetuid | 0o755},
		{Name: "repo-main/vendor/lib.zip", Data: string(nested)},
		{Name: "repo-main/empty/", Mode: fs.ModeDir | 0o755},
	}
}
