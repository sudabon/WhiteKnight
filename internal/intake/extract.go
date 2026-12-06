package intake

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path"
	"path/filepath"

	"github.com/sudabon/whiteknight/internal/config"
)

const extractBufferSize = 1 << 20

type byteLimit struct {
	bytes int64
	name  string
	value int64
}

func extract(ctx context.Context, cfg config.Intake, plan zipPlan, stage staging, zipSize int64) (int64, error) {
	root := filepath.Join(stage.dir, treeName)
	if err := mkdirPrivate(root); err != nil {
		return 0, fmt.Errorf("create extraction tree: %w", err)
	}
	dirs := map[string]bool{".": true}
	buffer := make([]byte, extractBufferSize)
	var total int64
	archiveLimit := ratioByteLimit(uint64(zipSize), cfg.MaxCompressionRatio) // #nosec G115 -- Size is the nonnegative received byte count.
	for _, entry := range plan.entries {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		dest := filepath.Join(root, filepath.FromSlash(entry.name))
		rel, err := filepath.Rel(root, dest)
		if err != nil || rel == "." || !filepath.IsLocal(rel) {
			return 0, entryError(zipUnsafe, entry.file.Name, "does not resolve inside the extraction tree")
		}
		dir := path.Dir(entry.name)
		if entry.dir {
			dir = entry.name
		}
		if mkdirErr := makeEntryDirectories(root, dir, dirs); mkdirErr != nil {
			if errors.Is(mkdirErr, os.ErrExist) {
				return 0, entryError(zipUnsafe, entry.file.Name, "collides with another extracted path")
			}
			return 0, fmt.Errorf("create extraction directory: %w", mkdirErr)
		}
		// The plan has already verified these sizes fit in int64.
		declared := int64(entry.file.UncompressedSize64) // #nosec G115 -- Validated by precheck.
		limit := byteLimit{declared, "declared uncompressed size", declared}
		for _, candidate := range []byteLimit{
			{cfg.MaxFileBytes, "single file bytes", cfg.MaxFileBytes},
			{cfg.MaxTotalBytes - total, "total extracted bytes", cfg.MaxTotalBytes},
			{ratioByteLimit(entry.file.CompressedSize64, cfg.MaxCompressionRatio), "compression ratio", cfg.MaxCompressionRatio},
			{archiveLimit - total, "archive compression ratio", cfg.MaxCompressionRatio},
		} {
			if candidate.bytes < limit.bytes {
				limit = candidate
			}
		}
		written, err := extractEntry(ctx, entry, dest, limit, buffer)
		if err != nil {
			return 0, err
		}
		total += written
	}
	return total, nil
}

func makeEntryDirectories(root, dir string, created map[string]bool) error {
	if created[dir] {
		return nil
	}
	if err := makeEntryDirectories(root, path.Dir(dir), created); err != nil {
		return err
	}
	if err := mkdirPrivate(filepath.Join(root, filepath.FromSlash(dir))); err != nil {
		return err
	}
	created[dir] = true
	return nil
}

func extractEntry(ctx context.Context, entry zipEntry, dest string, limit byteLimit, buffer []byte) (int64, error) {
	file := entry.file
	if entry.dir && (file.CompressedSize64 != 0 || file.CRC32 != 0) {
		// File.Open skips directory payloads. Check the stream if one was supplied.
		copy := *file
		copy.Name = ""
		file = &copy
	}
	reader, err := file.Open()
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, entryError(zipInvalid, entry.file.Name, "has an invalid local header")
	}
	defer func() { _ = reader.Close() }()
	if entry.dir {
		return copyEntry(ctx, io.Discard, reader, entry.file, limit, buffer)
	}
	output, err := createPrivate(dest)
	if errors.Is(err, os.ErrExist) {
		return 0, entryError(zipUnsafe, entry.file.Name, "collides with another extracted path")
	}
	if err != nil {
		return 0, fmt.Errorf("create extracted file: %w", err)
	}
	written, err := copyEntry(ctx, output, reader, entry.file, limit, buffer)
	closeErr := output.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, fmt.Errorf("close extracted file: %w", closeErr)
	}
	return written, nil
}

func copyEntry(ctx context.Context, dst io.Writer, src io.Reader, file *zip.File, limit byteLimit, buffer []byte) (int64, error) {
	var written int64
	crc := crc32.NewIEEE()
	dst = io.MultiWriter(dst, crc)
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		remaining := limit.bytes - written
		// Read up to the limit, then probe one byte. File.Open itself reports
		// ErrFormat and drops the excess byte if it exceeds the declared size.
		n, err := src.Read(buffer[:min(int64(len(buffer)), max(1, remaining))])
		if int64(n) > remaining || (remaining == 0 && errors.Is(err, zip.ErrFormat)) {
			return 0, limitError(zipLimit, file.Name, limit.name, limit.value)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			if errors.Is(err, zip.ErrChecksum) {
				return 0, entryError(zipInvalid, file.Name, "has a CRC-32 mismatch")
			}
			return 0, entryError(zipInvalid, file.Name, "contains invalid or truncated compressed data")
		}
		if n > 0 {
			if _, writeErr := dst.Write(buffer[:n]); writeErr != nil {
				return 0, fmt.Errorf("write extracted file: %w", writeErr)
			}
			written += int64(n)
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	// archive/zip permits a zero CRC without a data descriptor, so also
	// compare the calculated CRC directly with the central directory value.
	if crc.Sum32() != file.CRC32 {
		return 0, entryError(zipInvalid, file.Name, "has a CRC-32 mismatch")
	}
	return written, nil
}
