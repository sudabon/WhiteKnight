package config

import (
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Default resource limits of the OpenAPI normalizer.
const (
	DefaultNormalizeMaxDocumentBytes = 8 << 20
	DefaultNormalizeMaxDepth         = 128
	DefaultNormalizeMaxNodes         = 2_000_000
	DefaultNormalizeMaxEndpoints     = 5_000
	DefaultNormalizeTimeout          = 30 * time.Second
	DefaultNormalizeMaxRefChain      = 32
	DefaultNormalizeMaxAllOfDepth    = 32
	DefaultNormalizeMaxLLMTargets    = 200
	DefaultNormalizeLLMBatchSize     = 20
)

// Normalize holds the resource limits of the OpenAPI normalizer. Every value is
// positive once loaded.
type Normalize struct {
	// MaxDocumentBytes rejects larger documents before parsing (WK_NORMALIZE_MAX_DOCUMENT_BYTES).
	MaxDocumentBytes int64
	// MaxDepth bounds mapping and sequence nesting, aliases expanded (WK_NORMALIZE_MAX_DEPTH).
	MaxDepth int
	// MaxNodes bounds the node visits, alias and merge key expansion included (WK_NORMALIZE_MAX_NODES).
	MaxNodes int64
	// MaxEndpoints bounds the operations of a document (WK_NORMALIZE_MAX_ENDPOINTS).
	MaxEndpoints int
	// Timeout bounds the deterministic normalization (WK_NORMALIZE_TIMEOUT).
	Timeout time.Duration
	// MaxRefChain bounds the hops of a $ref chain (WK_NORMALIZE_MAX_REF_CHAIN).
	MaxRefChain int
	// MaxAllOfDepth bounds the nesting of merged allOf schemas (WK_NORMALIZE_MAX_ALLOF_DEPTH).
	MaxAllOfDepth int
	// MaxLLMTargets bounds the endpoints sent for LLM inference (WK_NORMALIZE_MAX_LLM_TARGETS).
	MaxLLMTargets int
	// LLMBatchSize is the number of endpoints per LLM call (WK_NORMALIZE_LLM_BATCH_SIZE).
	LLMBatchSize int
}

// DefaultNormalize returns the default normalizer limits.
func DefaultNormalize() Normalize {
	return Normalize{
		MaxDocumentBytes: DefaultNormalizeMaxDocumentBytes,
		MaxDepth:         DefaultNormalizeMaxDepth,
		MaxNodes:         DefaultNormalizeMaxNodes,
		MaxEndpoints:     DefaultNormalizeMaxEndpoints,
		Timeout:          DefaultNormalizeTimeout,
		MaxRefChain:      DefaultNormalizeMaxRefChain,
		MaxAllOfDepth:    DefaultNormalizeMaxAllOfDepth,
		MaxLLMTargets:    DefaultNormalizeMaxLLMTargets,
		LLMBatchSize:     DefaultNormalizeLLMBatchSize,
	}
}

func loadNormalize(get func(string) string) (Normalize, error) {
	var errs []error
	cfg := DefaultNormalize()
	positive := func(name string, bits int, set func(int64)) {
		raw := get(name)
		if raw == "" {
			return
		}
		n, err := strconv.ParseInt(raw, 10, bits)
		if err != nil || n <= 0 {
			errs = append(errs, fmt.Errorf("%s must be a positive integer", name))
			return
		}
		set(n)
	}
	setInt := func(target *int) func(int64) { return func(n int64) { *target = int(n) } }
	positive("WK_NORMALIZE_MAX_DOCUMENT_BYTES", 64, func(n int64) { cfg.MaxDocumentBytes = n })
	positive("WK_NORMALIZE_MAX_DEPTH", 32, setInt(&cfg.MaxDepth))
	positive("WK_NORMALIZE_MAX_NODES", 64, func(n int64) { cfg.MaxNodes = n })
	positive("WK_NORMALIZE_MAX_ENDPOINTS", 32, setInt(&cfg.MaxEndpoints))
	positive("WK_NORMALIZE_MAX_REF_CHAIN", 32, setInt(&cfg.MaxRefChain))
	positive("WK_NORMALIZE_MAX_ALLOF_DEPTH", 32, setInt(&cfg.MaxAllOfDepth))
	positive("WK_NORMALIZE_MAX_LLM_TARGETS", 32, setInt(&cfg.MaxLLMTargets))
	positive("WK_NORMALIZE_LLM_BATCH_SIZE", 32, setInt(&cfg.LLMBatchSize))
	if raw := get("WK_NORMALIZE_TIMEOUT"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			errs = append(errs, errors.New("WK_NORMALIZE_TIMEOUT must be a positive duration"))
		} else {
			cfg.Timeout = d
		}
	}
	return cfg, errors.Join(errs...)
}
