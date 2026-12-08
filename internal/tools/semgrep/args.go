package semgrep

import (
	"math"
	"strconv"
	"time"
)

// DefaultChildPATH is the fixed PATH passed to the Semgrep child process.
const DefaultChildPATH = "/usr/local/bin:/usr/bin:/bin"

// ScanArgsOptions holds the local paths and resource flags for semgrep scan.
type ScanArgsOptions struct {
	BuiltinRulesPath string
	CheckRulesPath   string
	SourceDir        string
	FileTimeout      time.Duration
	MaxMemoryMB      int
	MaxTargetBytes   int64
	Jobs             int
}

// BuildArgs builds the fixed-order argument list for `semgrep scan` per D3.
// Only the two engine-generated local rule files are passed to --config;
// registry references, URLs, metrics, and version checks are never enabled.
func BuildArgs(opts ScanArgsOptions) []string {
	timeoutSec := int(math.Ceil(opts.FileTimeout.Seconds()))
	if timeoutSec < 1 {
		timeoutSec = 1
	}
	jobs := opts.Jobs
	if jobs < 1 {
		jobs = 1
	}
	maxMem := opts.MaxMemoryMB
	if maxMem < 1 {
		maxMem = 1
	}
	maxTarget := opts.MaxTargetBytes
	if maxTarget < 1 {
		maxTarget = 1
	}

	return []string{
		"scan",
		"--config", opts.BuiltinRulesPath,
		"--config", opts.CheckRulesPath,
		"--json",
		"--dataflow-traces",
		"--metrics=off",
		"--disable-version-check",
		"--no-git-ignore",
		"--timeout", strconv.Itoa(timeoutSec),
		"--max-memory", strconv.Itoa(maxMem),
		"--max-target-bytes", strconv.FormatInt(maxTarget, 10),
		"--jobs", strconv.Itoa(jobs),
		opts.SourceDir,
	}
}

// BuildValidateArgs builds the argument list for offline isolated rule validation.
// Note: `semgrep --validate` attempts to fetch `p/semgrep-rule-lints` from semgrep.dev,
// so offline validation runs `semgrep scan --strict --json` against dummy language probes.
func BuildValidateArgs(rulesPath, probeDir string) []string {
	return []string{
		"scan",
		"--strict",
		"--config", rulesPath,
		"--json",
		"--metrics=off",
		"--disable-version-check",
		"--no-git-ignore",
		probeDir,
	}
}

// BuildEnv constructs an allowlist-only process environment for Semgrep.
// It never inherits parent environment variables (such as proxies or tokens).
func BuildEnv(workDir string) []string {
	return []string{
		"PATH=" + DefaultChildPATH,
		"HOME=" + workDir,
		"XDG_CONFIG_HOME=" + workDir,
		"XDG_CACHE_HOME=" + workDir,
		"LANG=C.UTF-8",
		"SEMGREP_SEND_METRICS=off",
		"SEMGREP_ENABLE_VERSION_CHECK=0",
		"PYTHONNOUSERSITE=1",
	}
}
