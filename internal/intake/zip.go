package intake

import (
	"archive/zip"
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/sudabon/whiteknight/internal/config"
)

const (
	zipInvalid = "source_zip_invalid"
	zipUnsafe  = "source_zip_unsafe_entry"
	zipLimit   = "source_zip_limit_exceeded"
	ratioFloor = 1 << 20
)

func validateEntryName(name string, cfg config.Intake) (string, error) {
	reject := func(reason string) (string, error) { return "", entryError(zipUnsafe, name, reason) }
	switch {
	case !utf8.ValidString(name):
		return reject("has an invalid UTF-8 name")
	case strings.ContainsFunc(name, func(r rune) bool { return r <= 0x1f || r == 0x7f }):
		return reject("contains a control character")
	case strings.ContainsRune(name, '\\'):
		return reject("contains a backslash")
	case strings.HasPrefix(name, "/"):
		return reject("has an absolute path")
	}
	for segment := range strings.SplitSeq(name, "/") {
		if segment == ".." {
			return reject("contains a parent directory reference")
		}
	}
	clean := path.Clean(name)
	if len(clean) >= 2 && clean[1] == ':' && ((clean[0] >= 'A' && clean[0] <= 'Z') || (clean[0] >= 'a' && clean[0] <= 'z')) {
		return reject("has a drive designation")
	}
	if clean == "." || !filepath.IsLocal(filepath.FromSlash(clean)) {
		return reject("does not resolve to a local entry")
	}
	if int64(len(clean)) > cfg.MaxPathBytes {
		return "", limitError(zipUnsafe, name, "path bytes", cfg.MaxPathBytes)
	}
	if depth := int64(strings.Count(clean, "/")) + 1; depth > cfg.MaxDepth {
		return "", limitError(zipUnsafe, name, "path depth", cfg.MaxDepth)
	}
	for segment := range strings.SplitSeq(clean, "/") {
		if int64(len(segment)) > cfg.MaxSegmentBytes {
			return "", limitError(zipUnsafe, name, "path segment bytes", cfg.MaxSegmentBytes)
		}
	}
	return clean, nil
}

type zipEntry struct {
	file *zip.File
	name string
	dir  bool
}

type pathKind uint8

const (
	implicitDirectory pathKind = iota + 1
	explicitDirectory
	regularFile
)

type zipPlan struct {
	entries   []zipEntry
	fileCount int
}

func precheck(ctx context.Context, cfg config.Intake, r io.ReaderAt, size int64, entryCount *int) (zipPlan, error) {
	zr, err := zip.NewReader(contextReaderAt{ctx, r}, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		if ctx.Err() != nil {
			return zipPlan{}, ctx.Err()
		}
		return zipPlan{}, &Error{Code: zipInvalid, Message: "source_zip is not a valid ZIP archive"}
	}
	*entryCount = len(zr.File)
	if int64(len(zr.File)) > cfg.MaxEntries {
		return zipPlan{}, limitError(zipLimit, "", "zip entries", cfg.MaxEntries)
	}
	plan := zipPlan{entries: make([]zipEntry, 0, len(zr.File))}
	paths := make(map[string]pathKind, len(zr.File))
	var total int64
	for _, file := range zr.File {
		if err := ctx.Err(); err != nil {
			return zipPlan{}, err
		}
		typ := file.Mode().Type()
		isDirectory := typ == fs.ModeDir
		switch {
		case file.Flags&1 != 0:
			return zipPlan{}, entryError(zipInvalid, file.Name, "is encrypted")
		case file.Method != zip.Store && file.Method != zip.Deflate:
			return zipPlan{}, entryError(zipInvalid, file.Name, "uses an unsupported compression method")
		case typ != 0 && !isDirectory:
			return zipPlan{}, entryError(zipUnsafe, file.Name, "is neither a regular file nor a directory")
		case isDirectory && file.UncompressedSize64 != 0:
			return zipPlan{}, entryError(zipInvalid, file.Name, "is a directory with nonzero declared size")
		}
		name, err := validateEntryName(file.Name, cfg)
		if err != nil {
			return zipPlan{}, err
		}
		if pathErr := registerPath(paths, name, file.Name, isDirectory); pathErr != nil {
			return zipPlan{}, pathErr
		}
		if file.UncompressedSize64 > uint64(cfg.MaxFileBytes) { // #nosec G115 -- Validated at startup.
			return zipPlan{}, limitError(zipLimit, file.Name, "single file bytes", cfg.MaxFileBytes)
		}
		if file.UncompressedSize64 > uint64(cfg.MaxTotalBytes-total) { // #nosec G115 -- Each previous entry fit the remaining budget.
			return zipPlan{}, limitError(zipLimit, file.Name, "total extracted bytes", cfg.MaxTotalBytes)
		}
		declared := int64(file.UncompressedSize64) // #nosec G115 -- Checked against the configured int64 limits above.
		if declared > ratioByteLimit(file.CompressedSize64, cfg.MaxCompressionRatio) {
			return zipPlan{}, limitError(zipLimit, file.Name, "compression ratio", cfg.MaxCompressionRatio)
		}
		// Verify local headers and the compressed section before creating a tree.
		offset, err := file.DataOffset()
		if ctx.Err() != nil {
			return zipPlan{}, ctx.Err()
		}
		// #nosec G115 -- The offset range checks guarantee a nonnegative difference.
		if err != nil || offset < 0 || offset > size || file.CompressedSize64 > uint64(size-offset) {
			return zipPlan{}, entryError(zipInvalid, file.Name, "has an invalid compressed data range")
		}
		total += declared
		plan.entries = append(plan.entries, zipEntry{file: file, name: name, dir: isDirectory})
		if !isDirectory {
			plan.fileCount++
		}
	}
	if total > ratioByteLimit(uint64(size), cfg.MaxCompressionRatio) { // #nosec G115 -- archive/zip rejected a negative size.
		return zipPlan{}, limitError(zipLimit, "", "archive compression ratio", cfg.MaxCompressionRatio)
	}
	if plan.fileCount == 0 {
		return zipPlan{}, &Error{Code: zipInvalid, Message: "source_zip must contain at least one regular file"}
	}
	return plan, nil
}

func registerPath(paths map[string]pathKind, name, original string, directory bool) error {
	const collision = "has a file and directory path collision"
	switch paths[name] {
	case regularFile, explicitDirectory:
		if directory != (paths[name] == explicitDirectory) {
			return entryError(zipUnsafe, original, collision)
		}
		return entryError(zipUnsafe, original, "duplicates another entry after normalization")
	case implicitDirectory:
		if !directory {
			return entryError(zipUnsafe, original, collision)
		}
	}
	if directory {
		paths[name] = explicitDirectory
	} else {
		paths[name] = regularFile
	}
	for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
		if paths[parent] == regularFile {
			return entryError(zipUnsafe, original, collision)
		}
		if paths[parent] != 0 {
			break
		}
		paths[parent] = implicitDirectory
	}
	return nil
}

// The ratio ceiling only applies to output larger than one MiB.
func ratioByteLimit(compressed uint64, ratio int64) int64 {
	compressed = max(compressed, 1)
	if compressed > uint64(math.MaxInt64/ratio) { // #nosec G115 -- Ratio is positive and validated at startup.
		return math.MaxInt64
	}
	return max(ratioFloor, int64(compressed)*ratio) // #nosec G115 -- Overflow checked before conversion.
}

type contextReaderAt struct {
	ctx context.Context
	r   io.ReaderAt
}

func (r contextReaderAt) ReadAt(p []byte, offset int64) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.ReadAt(p, offset)
}
