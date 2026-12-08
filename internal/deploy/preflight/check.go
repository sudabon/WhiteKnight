//go:build linux || darwin

package preflight

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	dataRootDefault     = "/var/lib/whiteknight"
	defaultMinFreeBytes = 4 << 30
)

type dataConfig struct {
	root         string
	blobDir      string
	sourcesDir   string
	tmpDir       string
	minFreeBytes uint64
	allowExec    bool
}

type systemChecks struct {
	uid       int
	mounts    func() ([]mount, error)
	freeBytes func(string) (uint64, error)
}

// Check validates the container's storage before starting the server.
func Check(warn func(error)) error {
	cfg := dataConfig{
		root:         dataRootDefault,
		blobDir:      os.Getenv("WK_BLOB_DIR"),
		sourcesDir:   os.Getenv("WK_INTAKE_SOURCES_DIR"),
		tmpDir:       os.Getenv("TMPDIR"),
		minFreeBytes: defaultMinFreeBytes,
		allowExec:    os.Getenv("WK_DEPLOY_ALLOW_EXEC_DATA") == "true",
	}
	if value := os.Getenv("WK_DEPLOY_MIN_FREE_BYTES"); value != "" {
		minFree, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return problem("data_root_invalid_min_free", cfg.root)
		}
		cfg.minFreeBytes = minFree
	}
	return cfg.check(systemChecks{uid: os.Geteuid(), mounts: readMountInfo, freeBytes: availableBytes}, warn)
}

func (cfg dataConfig) check(system systemChecks, warn func(error)) error {
	info, err := os.Stat(cfg.root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return problem("data_root_missing", cfg.root)
	case err != nil:
		return problem("data_root_not_writable", cfg.root)
	case !info.IsDir():
		return problem("data_root_not_directory", cfg.root)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != system.uid {
		return problem("data_root_bad_owner", cfg.root)
	}
	if info.Mode().Perm()&0022 != 0 {
		return problem("data_root_too_permissive", cfg.root)
	}
	rootPath, err := filepath.EvalSymlinks(cfg.root)
	if err != nil || info.Mode().Perm()&0300 != 0300 || !writable(rootPath) {
		return problem("data_root_not_writable", cfg.root)
	}

	dirs, err := cfg.relativeDirs()
	if err != nil {
		return err
	}
	mounts, err := system.mounts()
	if err != nil {
		return problem("data_root_mount_unavailable", cfg.root)
	}
	if err = cfg.checkMounts(rootPath, dirs, mounts, warn); err != nil {
		return err
	}
	available, err := system.freeBytes(rootPath)
	if err != nil {
		return problem("data_root_space_unavailable", cfg.root)
	}
	if available < cfg.minFreeBytes {
		return problem("data_root_low_space", cfg.root)
	}

	return prepareDirectories(rootPath, dirs, filepath.Clean(cfg.tmpDir))
}

func (cfg dataConfig) relativeDirs() ([]string, error) {
	paths := []string{cfg.blobDir, cfg.sourcesDir, cfg.tmpDir}
	dirs := make([]string, 0, len(paths))
	for _, path := range paths {
		relative, err := filepath.Rel(cfg.root, path)
		if err != nil || !filepath.IsLocal(relative) || relative == "." {
			return nil, problem("path_outside_data_root", path)
		}
		dirs = append(dirs, relative)
	}
	// The scratch directory is emptied on each startup, so it must not share
	// a subtree with persisted data.
	tmp := dirs[2]
	for _, persistent := range dirs[:2] {
		if containsPath(persistent, tmp) || containsPath(tmp, persistent) {
			return nil, problem("path_overlap", cfg.tmpDir)
		}
	}
	return dirs, nil
}

func (cfg dataConfig) checkMounts(root string, dirs []string, mounts []mount, warn func(error)) error {
	paths := []string{root}
	for _, dir := range dirs {
		paths = append(paths, filepath.Join(root, dir))
	}
	warned := make(map[string]bool)
	for _, path := range paths {
		mounted, found := mountFor(mounts, path)
		if !found {
			return problem("data_root_mount_unavailable", path)
		}
		if mounted.noexec {
			continue
		}
		diagnostic := problem("data_root_exec_allowed", path)
		if !cfg.allowExec {
			return diagnostic
		}
		if !warned[mounted.path] {
			warn(diagnostic)
			warned[mounted.path] = true
		}
	}
	tmp := paths[len(paths)-1]
	for _, mounted := range mounts {
		if mounted.path != tmp && containsPath(tmp, mounted.path) {
			return problem("tmp_dir_nested_mount", mounted.path)
		}
	}
	return nil
}

func prepareDirectories(path string, dirs []string, tmpPath string) error {
	root, err := os.OpenRoot(path)
	if err != nil {
		return problem("data_root_not_writable", path)
	}
	defer func() { _ = root.Close() }()

	for _, dir := range dirs {
		current := ""
		for component := range strings.SplitSeq(dir, string(filepath.Separator)) {
			current = filepath.Join(current, component)
			info, statErr := root.Lstat(current)
			if statErr == nil && info.Mode()&os.ModeSymlink != 0 {
				return problem("path_outside_data_root", filepath.Join(path, current))
			}
			if errors.Is(statErr, fs.ErrNotExist) {
				statErr = root.Mkdir(current, 0700)
			}
			if statErr != nil {
				return problem("data_root_not_writable", filepath.Join(path, current))
			}
		}
		if !writable(filepath.Join(path, dir)) {
			return problem("data_root_not_writable", filepath.Join(path, dir))
		}
	}
	tmp := dirs[len(dirs)-1]
	names, err := fs.ReadDir(root.FS(), tmp)
	if err != nil {
		return problem("tmp_dir_cleanup_failed", tmpPath)
	}
	for _, name := range names {
		if err := root.RemoveAll(filepath.Join(tmp, name.Name())); err != nil {
			return problem("tmp_dir_cleanup_failed", tmpPath)
		}
	}
	return nil
}

func problem(code, path string) error {
	return fmt.Errorf("%s %q", code, path)
}

func writable(path string) bool {
	file, err := os.CreateTemp(path, ".wk-preflight-*")
	if err != nil {
		return false
	}
	closeErr := file.Close()
	removeErr := os.Remove(file.Name())
	return closeErr == nil && removeErr == nil
}

func readMountInfo() ([]mount, error) {
	info, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer func() { _ = info.Close() }()
	return parseMountInfo(info)
}

func availableBytes(path string) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, err
	}
	return statfsAvailableBytes(int64(stat.Bsize), uint64(stat.Bavail))
}

func statfsAvailableBytes(blockSize int64, availableBlocks uint64) (uint64, error) {
	if blockSize <= 0 {
		return 0, errors.New("invalid filesystem block size")
	}
	size := uint64(blockSize)
	if availableBlocks > math.MaxUint64/size {
		return math.MaxUint64, nil
	}
	return availableBlocks * size, nil
}
