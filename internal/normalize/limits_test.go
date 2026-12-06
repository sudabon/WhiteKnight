package normalize

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sudabon/whiteknight/internal/config"
)

func baseEnv() map[string]string {
	return map[string]string{
		"WK_DATABASE_URL":       "postgres://localhost/whiteknight",
		"WK_OPERATORS_FILE":     "/etc/whiteknight/operators.yaml",
		"WK_KEKS":               "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           "/var/lib/whiteknight/blobs",
		"WK_INTAKE_SOURCES_DIR": "/var/lib/whiteknight/sources",
	}
}

func loadConfig(env map[string]string) (config.Config, error) {
	return config.LoadFrom(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
}

func TestLimitsConfig(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, err := loadConfig(baseEnv())
		if err != nil {
			t.Fatal(err)
		}
		want := Limits{
			MaxDocumentBytes: 8 << 20, MaxDepth: 128, MaxNodes: 2_000_000, MaxEndpoints: 5_000, Timeout: 30 * time.Second,
			MaxRefChain: 32, MaxAllOfDepth: 32, MaxLLMTargets: 200, LLMBatchSize: 20,
		}
		if cfg.Normalize != want {
			t.Errorf("Normalize = %+v, want %+v", cfg.Normalize, want)
		}
		if DefaultLimits() != want {
			t.Errorf("DefaultLimits = %+v, want %+v", DefaultLimits(), want)
		}
		if got := (&Normalizer{}).limits(); got != want {
			t.Errorf("zero Normalizer limits = %+v, want defaults", got)
		}
	})

	t.Run("environment overrides", func(t *testing.T) {
		env := baseEnv()
		for k, v := range map[string]string{
			"WK_NORMALIZE_MAX_DOCUMENT_BYTES": "1024",
			"WK_NORMALIZE_MAX_DEPTH":          "16",
			"WK_NORMALIZE_MAX_NODES":          "5000",
			"WK_NORMALIZE_MAX_ENDPOINTS":      "10",
			"WK_NORMALIZE_TIMEOUT":            "2s",
			"WK_NORMALIZE_MAX_REF_CHAIN":      "4",
			"WK_NORMALIZE_MAX_ALLOF_DEPTH":    "3",
			"WK_NORMALIZE_MAX_LLM_TARGETS":    "50",
			"WK_NORMALIZE_LLM_BATCH_SIZE":     "5",
		} {
			env[k] = v
		}
		cfg, err := loadConfig(env)
		if err != nil {
			t.Fatal(err)
		}
		want := Limits{
			MaxDocumentBytes: 1024, MaxDepth: 16, MaxNodes: 5000, MaxEndpoints: 10, Timeout: 2 * time.Second,
			MaxRefChain: 4, MaxAllOfDepth: 3, MaxLLMTargets: 50, LLMBatchSize: 5,
		}
		if cfg.Normalize != want {
			t.Errorf("Normalize = %+v, want %+v", cfg.Normalize, want)
		}
		if got := (&Normalizer{Limits: cfg.Normalize}).limits(); got != want {
			t.Errorf("Normalizer limits = %+v, want %+v", got, want)
		}
	})

	t.Run("non-positive values fail at startup", func(t *testing.T) {
		for _, kv := range [][2]string{
			{"WK_NORMALIZE_MAX_DOCUMENT_BYTES", "0"},
			{"WK_NORMALIZE_MAX_DEPTH", "-1"},
			{"WK_NORMALIZE_MAX_NODES", "0"},
			{"WK_NORMALIZE_MAX_ENDPOINTS", "-5"},
			{"WK_NORMALIZE_TIMEOUT", "0s"},
			{"WK_NORMALIZE_TIMEOUT", "-1s"},
			{"WK_NORMALIZE_MAX_REF_CHAIN", "0"},
			{"WK_NORMALIZE_MAX_ALLOF_DEPTH", "0"},
			{"WK_NORMALIZE_MAX_LLM_TARGETS", "0"},
			{"WK_NORMALIZE_LLM_BATCH_SIZE", "0"},
			{"WK_NORMALIZE_MAX_DEPTH", "many"},
			{"WK_NORMALIZE_MAX_DEPTH", "99999999999"},
		} {
			env := baseEnv()
			env[kv[0]] = kv[1]
			if _, err := loadConfig(env); err == nil || !strings.Contains(err.Error(), kv[0]) {
				t.Errorf("%s=%s: error = %v, want an error naming the variable", kv[0], kv[1], err)
			}
		}
	})
}

func TestLimits_SizeRejectedBeforeParse(t *testing.T) {
	parsed := 0
	n := &Normalizer{
		Limits: Limits{MaxDocumentBytes: 64},
		parse: func(ctx context.Context, doc []byte) (*yaml.Node, error) {
			parsed++
			return parseDocument(ctx, doc)
		},
	}
	doc := doc30("paths: {}\n")
	doc += strings.Repeat("#", 65-len(doc))
	if len(doc) != 65 {
		t.Fatalf("document is %d bytes", len(doc))
	}
	mustFail(t, n, doc, CodeLimitExceeded)
	if parsed != 0 {
		t.Errorf("the parser ran %d times for an oversized document", parsed)
	}
	// At the limit the document is parsed.
	mustFail(t, n, doc[:64], CodeNoEndpoints)
	if parsed != 1 {
		t.Errorf("the parser ran %d times for a document at the limit", parsed)
	}
}

// billionLaughs returns a document whose nested aliases expand to 10^levels nodes.
func billionLaughs(levels int) string {
	var sb strings.Builder
	sb.WriteString(doc30("paths: {}\nx-bomb:\n"))
	sb.WriteString("  l0: &l0 [lol, lol, lol, lol, lol, lol, lol, lol, lol, lol]\n")
	for i := 1; i < levels; i++ {
		fmt.Fprintf(&sb, "  l%d: &l%d [", i, i)
		for j := range 10 {
			if j > 0 {
				sb.WriteString(", ")
			}
			fmt.Fprintf(&sb, "*l%d", i-1)
		}
		sb.WriteString("]\n")
	}
	return sb.String()
}

func TestLimits_AliasBomb(t *testing.T) {
	doc := billionLaughs(12)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	e := mustFail(t, nil, doc, CodeLimitExceeded)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if !strings.Contains(e.Message, "nodes") {
		t.Errorf("message = %q, want the node limit", e.Message)
	}
	if elapsed > DefaultLimits().Timeout {
		t.Errorf("took %s, more than the time limit", elapsed)
	}
	// Memory follows the document, not the expansion (10^12 nodes).
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 16<<20 {
		t.Errorf("allocated %d bytes for a %d-byte document", grown, len(doc))
	}

	// Merge keys are charged too.
	var sb strings.Builder
	sb.WriteString(doc30("paths: {}\nx-merge:\n  m0: &m0 {a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: 8}\n"))
	for i := 1; i < 12; i++ {
		fmt.Fprintf(&sb, "  m%d: &m%d {<<: *m%d, k%d: [*m%d, *m%d, *m%d, *m%d, *m%d, *m%d, *m%d, *m%d]}\n", i, i, i-1, i, i-1, i-1, i-1, i-1, i-1, i-1, i-1, i-1)
	}
	mustFail(t, nil, sb.String(), CodeLimitExceeded)

	// The same structure within the budget is accepted.
	ok := strings.Replace(billionLaughs(3), "paths: {}", "paths: {/a: {get: {responses: {'200': {description: ok}}}}}", 1)
	mustNormalize(t, ok)
}

func TestLimits_DeepNesting(t *testing.T) {
	deep := func(depth int) string {
		return doc30("paths: {/a: {get: {responses: {'200': {description: ok}}}}}\nx-deep: " +
			strings.Repeat("{a: ", depth) + "1" + strings.Repeat("}", depth) + "\n")
	}
	mustNormalize(t, deep(100))
	e := mustFail(t, nil, deep(200), CodeLimitExceeded)
	if !strings.Contains(e.Message, "nesting depth") {
		t.Errorf("message = %q", e.Message)
	}
	// Nesting reached through aliases counts as well.
	aliased := doc30("paths: {/a: {get: {responses: {'200': {description: ok}}}}}\nx-anchor: &deep " +
		strings.Repeat("[", 100) + "1" + strings.Repeat("]", 100) + "\nx-use: " + strings.Repeat("[", 60) + "*deep" + strings.Repeat("]", 60) + "\n")
	mustFail(t, nil, aliased, CodeLimitExceeded)
	// Beyond the parser's own limit the error is still a limit error.
	mustFail(t, &Normalizer{Limits: Limits{MaxDepth: 20000}}, doc30("x: "+strings.Repeat("[", 10001)+strings.Repeat("]", 10001)+"\n"), CodeLimitExceeded)
	// A self-containing alias is rejected.
	mustFail(t, nil, doc30("paths: {}\nx-loop: &loop [*loop]\n"), CodeParseError)
}

func TestLimits_Timeout(t *testing.T) {
	n := &Normalizer{Limits: Limits{Timeout: time.Nanosecond}}
	e := mustFail(t, n, doc30("paths: {/a: {get: {responses: {'200': {description: ok}}}}}\n"), CodeLimitExceeded)
	if !strings.Contains(e.Message, "time limit") {
		t.Errorf("message = %q", e.Message)
	}

	// A slow document stops at the limit, not when the work is done.
	big := doc30("paths: {/a: {get: {responses: {'200': {description: ok}}}}}\nx-big: [" +
		strings.Repeat("1, ", 1_000_000) + "1]\n")
	n = &Normalizer{Limits: Limits{Timeout: 5 * time.Millisecond, MaxNodes: 1 << 40}}
	start := time.Now()
	mustFail(t, n, big, CodeLimitExceeded)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("took %s with a 5ms limit", elapsed)
	}
	mustNormalize(t, big)
}

func TestCancel_BeforeStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m, err := (&Normalizer{}).Normalize(ctx, testProjectID, []byte(doc30("paths: {/a: {get: {responses: {'200': {description: ok}}}}}\n")))
	if m != nil || !errors.Is(err, context.Canceled) || IsInputError(err) {
		t.Errorf("Normalize = %v, %v; want no model and a non-input cancellation error", m, err)
	}
}

func TestCancel_DuringWalk(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := &Normalizer{
		Limits: Limits{MaxNodes: 1 << 40},
		parse: func(pctx context.Context, doc []byte) (*yaml.Node, error) {
			y, err := parseDocument(pctx, doc)
			cancel() // the caller gives up once parsing is done
			return y, err
		},
	}
	m, err := n.Normalize(ctx, testProjectID, []byte(billionLaughs(9)))
	if m != nil || !errors.Is(err, context.Canceled) || IsInputError(err) {
		t.Errorf("Normalize = %v, %v; want no model and a non-input cancellation error", m, err)
	}
}

func TestCancel_Deadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	m, err := (&Normalizer{}).Normalize(ctx, testProjectID, []byte(doc30("paths: {}\n")))
	if m != nil || !errors.Is(err, context.DeadlineExceeded) || IsInputError(err) {
		t.Errorf("Normalize = %v, %v; want the caller's deadline as a non-input error", m, err)
	}
}
