package ziptest

import (
	"archive/zip"
	"bytes"
	"errors"
	"hash/crc32"
	"path/filepath"
	"testing"

	"github.com/sudabon/whiteknight/internal/intake/intaketest"
)

func TestBuilders(t *testing.T) {
	cases := append(Rejections(), ContentRejections()...)
	cases = append(cases, Case{Name: "normal", Entries: Normal(t)})
	for _, test := range cases {
		t.Run(test.Name, func(t *testing.T) {
			b := Build(t, test.Entries...)
			archive, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
			if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
				t.Fatal(err)
			}
			if len(archive.File) != len(test.Entries) {
				t.Fatalf("entry count = %d, want %d", len(archive.File), len(test.Entries))
			}
			for i, entry := range test.Entries {
				file := archive.File[i]
				wantSize, wantCRC := uint64(len(entry.Data)), crc32.ChecksumIEEE([]byte(entry.Data))
				if entry.Raw != nil {
					wantSize, wantCRC = entry.Raw.Size, entry.Raw.CRC
					if file.Flags != entry.Raw.Flags {
						t.Errorf("%q flags = %d, want %d", file.Name, file.Flags, entry.Raw.Flags)
					}
				}
				if file.Name != entry.Name || file.Mode() != entry.Mode || file.Method != entry.Method ||
					file.UncompressedSize64 != wantSize || file.CRC32 != wantCRC {
					t.Errorf("entry %d = %q, %v, method %d, size %d, CRC %x", i, file.Name,
						file.Mode(), file.Method, file.UncompressedSize64, file.CRC32)
				}
			}
		})
	}
	files := intaketest.LifecycleFiles(filepath.Join(t.TempDir(), "marker"))
	b := intaketest.Zip(t, files)
	archive, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(archive.File) != len(files) {
		t.Fatalf("invalid lifecycle fixture: %v", err)
	}
	for _, f := range archive.File {
		if data, ok := files[f.Name]; !ok || f.Mode() != 0o755 || f.CRC32 != crc32.ChecksumIEEE([]byte(data)) {
			t.Errorf("unexpected lifecycle entry %q", f.Name)
		}
	}
}
