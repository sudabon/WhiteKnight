package semgrep

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var semverExtractPattern = regexp.MustCompile(`\b(\d+)\.(\d+)\.(\d+)\b`)

// Semver represents a MAJOR.MINOR.PATCH version triple.
type Semver struct {
	Major int
	Minor int
	Patch int
}

// String formats Semver as MAJOR.MINOR.PATCH.
func (v Semver) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// ParseVersion extracts the first MAJOR.MINOR.PATCH version from raw text.
func ParseVersion(raw string) (Semver, error) {
	trimmed := strings.TrimSpace(raw)
	m := semverExtractPattern.FindStringSubmatch(trimmed)
	if len(m) != 4 {
		return Semver{}, fmt.Errorf("could not parse semgrep version from %q", trimmed)
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return Semver{}, fmt.Errorf("parse major version: %w", err)
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return Semver{}, fmt.Errorf("parse minor version: %w", err)
	}
	patch, err := strconv.Atoi(m[3])
	if err != nil {
		return Semver{}, fmt.Errorf("parse patch version: %w", err)
	}
	return Semver{Major: major, Minor: minor, Patch: patch}, nil
}

// CompareVersion compares a and b, returning -1 if a < b, 0 if a == b, +1 if a > b.
func CompareVersion(a, b Semver) int {
	if a.Major != b.Major {
		if a.Major < b.Major {
			return -1
		}
		return 1
	}
	if a.Minor != b.Minor {
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	}
	if a.Patch != b.Patch {
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	}
	return 0
}
