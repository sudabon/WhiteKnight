package preflight

import (
	"bufio"
	"errors"
	"io"
	"path/filepath"
	"strings"
)

type mount struct {
	path   string
	noexec bool
}

var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

func parseMountInfo(input io.Reader) ([]mount, error) {
	var mounts []mount
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		before, after, found := strings.Cut(scanner.Text(), " - ")
		fields := strings.Fields(before)
		if !found || len(fields) < 6 || len(strings.Fields(after)) < 3 {
			return nil, errors.New("invalid mountinfo record")
		}
		path := mountEscapes.Replace(fields[4])
		if !filepath.IsAbs(path) {
			return nil, errors.New("invalid mount point")
		}
		// The left-hand options describe this mount, including bind mounts.
		mounts = append(mounts, mount{path: filepath.Clean(path), noexec: strings.Contains(","+fields[5]+",", ",noexec,")})
	}
	return mounts, scanner.Err()
}

func mountFor(mounts []mount, path string) (mount, bool) {
	var best mount
	for _, candidate := range mounts {
		if len(candidate.path) >= len(best.path) && containsPath(candidate.path, path) {
			best = candidate
		}
	}
	return best, best.path != ""
}

func containsPath(root, path string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && filepath.IsLocal(relative)
}
