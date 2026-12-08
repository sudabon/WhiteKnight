package static

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var excludedDirs = map[string]bool{
	".git":          true,
	".hg":           true,
	".svn":          true,
	"node_modules":  true,
	"vendor":        true,
	".venv":         true,
	"venv":          true,
	"site-packages": true,
	"__pycache__":   true,
	"dist":          true,
	"build":         true,
	"coverage":      true,
	"__tests__":     true,
	"tests":         true,
	"test":          true,
}

var supportedExtensions = map[string]bool{
	".go":  true,
	".js":  true,
	".mjs": true,
	".cjs": true,
	".ts":  true,
	".mts": true,
	".cts": true,
	".py":  true,
}

// StageResult describes a staged copy of eligible source files ready for Semgrep.
type StageResult struct {
	WorkDir       string
	SourceDir     string
	RulesDir      string
	Files         []string // sorted project-relative slash paths
	ScannedCount  int
	ExcludedCount int
	Warnings      []Warning
}

// Cleanup deletes the temporary staging workspace. Safe to call multiple times.
func (s *StageResult) Cleanup() error {
	if s == nil || s.WorkDir == "" {
		return nil
	}
	err := os.RemoveAll(s.WorkDir)
	s.WorkDir = ""
	return err
}

// StageSources creates an isolated temporary workspace and copies only eligible
// regular source files (mode 0600, no execute bit) into <workDir>/src, skipping
// excluded directories, test files, ignore files, non-regular entries, and files
// exceeding maxFileBytes (recording a file_too_large warning for oversized ones).
func StageSources(srcRoot string, maxFileBytes int64) (*StageResult, error) {
	info, err := os.Lstat(srcRoot)
	if err != nil {
		return nil, fmt.Errorf("stat source root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("source root %q is not a directory", srcRoot)
	}

	workDir, err := os.MkdirTemp("", "wk-static-*")
	if err != nil {
		return nil, fmt.Errorf("create staging workspace: %w", err)
	}

	srcDir := filepath.Join(workDir, "src")
	rulesDir := filepath.Join(workDir, "rules")
	for _, dir := range []string{srcDir, rulesDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			_ = os.RemoveAll(workDir)
			return nil, fmt.Errorf("create staging subdir: %w", err)
		}
	}

	res := &StageResult{
		WorkDir:   workDir,
		SourceDir: srcDir,
		RulesDir:  rulesDir,
		Files:     []string{},
		Warnings:  []Warning{},
	}

	if err := walkStage(srcRoot, "", srcDir, maxFileBytes, res); err != nil {
		_ = res.Cleanup()
		return nil, err
	}

	slices.Sort(res.Files)
	sortWarnings(res.Warnings)
	return res, nil
}

func walkStage(srcRoot, relDir, dstRoot string, maxFileBytes int64, res *StageResult) error {
	curDir := srcRoot
	if relDir != "" {
		curDir = filepath.Join(srcRoot, relDir)
	}
	entries, err := os.ReadDir(curDir)
	if err != nil {
		return fmt.Errorf("read dir %q: %w", relDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		relPath := name
		if relDir != "" {
			relPath = relDir + "/" + name
		}
		fullPath := filepath.Join(curDir, name)

		// Lstat ensures symlinks are never followed (defense-in-depth beyond #2).
		fi, err := os.Lstat(fullPath)
		if err != nil {
			return fmt.Errorf("lstat %q: %w", relPath, err)
		}

		if fi.Mode()&os.ModeSymlink != 0 {
			res.ExcludedCount++
			continue
		}
		if fi.IsDir() {
			if excludedDirs[name] {
				res.ExcludedCount++
				continue
			}
			if err := walkStage(srcRoot, relPath, dstRoot, maxFileBytes, res); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			res.ExcludedCount++
			continue
		}
		if !isEligibleSourceFile(name) {
			res.ExcludedCount++
			continue
		}
		if maxFileBytes > 0 && fi.Size() > maxFileBytes {
			res.ExcludedCount++
			res.Warnings = append(res.Warnings, Warning{
				Code:    WarnFileTooLarge,
				Message: fmt.Sprintf("file %s (%d bytes) exceeds static_max_file_bytes (%d)", relPath, fi.Size(), maxFileBytes),
				File:    relPath,
				Detail: map[string]any{
					"size_bytes": fi.Size(),
					"max_bytes":  maxFileBytes,
				},
			})
			continue
		}

		dstPath := filepath.Join(dstRoot, filepath.FromSlash(relPath))
		if err := copyFile0600(fullPath, dstPath); err != nil {
			return fmt.Errorf("stage file %q: %w", relPath, err)
		}
		res.Files = append(res.Files, relPath)
		res.ScannedCount++
	}
	return nil
}

func isEligibleSourceFile(baseName string) bool {
	lower := strings.ToLower(baseName)
	if strings.HasSuffix(lower, ".d.ts") {
		return false
	}
	ext := strings.ToLower(filepath.Ext(baseName))
	if !supportedExtensions[ext] {
		return false
	}
	if isExcludedTestFile(baseName, lower) {
		return false
	}
	return true
}

func isExcludedTestFile(baseName, lower string) bool {
	if strings.HasSuffix(lower, "_test.go") {
		return true
	}
	if lower == "conftest.py" {
		return true
	}
	if strings.HasSuffix(lower, ".py") && (strings.HasPrefix(lower, "test_") || strings.HasSuffix(lower, "_test.py")) {
		return true
	}
	for _, jsExt := range []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"} {
		if strings.HasSuffix(lower, ".test"+jsExt) || strings.HasSuffix(lower, ".spec"+jsExt) {
			return true
		}
	}
	_ = baseName
	return false
}

func copyFile0600(srcPath, dstPath string) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	in, err := os.Open(srcPath) // #nosec G304 -- Path comes from validated source root walk.
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- Destination is inside private staging directory.
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
