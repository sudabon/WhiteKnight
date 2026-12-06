package llm

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Environment variables read by LoadConfig.
//
//nolint:gosec // G101 false positive: these are variable names, not credentials.
const (
	EnvEnabled         = "WK_LLM_ENABLED"
	EnvBaseURL         = "WK_LLM_BASE_URL"
	EnvModel           = "WK_LLM_MODEL"
	EnvAPIKey          = "WK_LLM_API_KEY"
	EnvTimeoutSeconds  = "WK_LLM_TIMEOUT_SECONDS"
	EnvMaxConcurrency  = "WK_LLM_MAX_CONCURRENCY"
	EnvMaxOutputTokens = "WK_LLM_MAX_OUTPUT_TOKENS"
	EnvMaxPromptBytes  = "WK_LLM_MAX_PROMPT_BYTES"
	EnvMaxTokensParam  = "WK_LLM_MAX_TOKENS_PARAM"
	EnvPricingFile     = "WK_LLM_PRICING_FILE"
)

// Defaults applied when the corresponding variable is unset.
const (
	DefaultTimeout         = 60 * time.Second
	DefaultMaxConcurrency  = 2
	DefaultMaxOutputTokens = 1024
	DefaultMaxPromptBytes  = 262144
)

const (
	redacted          = "****"
	maxTimeoutSeconds = math.MaxInt64 / int64(time.Second)
)

// MaxTokensParam is the request key that carries the output token limit.
type MaxTokensParam string

// Output token limit keys accepted by OpenAI-compatible servers.
const (
	ParamMaxTokens           MaxTokensParam = "max_tokens"
	ParamMaxCompletionTokens MaxTokensParam = "max_completion_tokens"
)

func (p MaxTokensParam) valid() bool {
	return p == ParamMaxTokens || p == ParamMaxCompletionTokens
}

// APIKey holds the LLM API key. Every way of printing it (fmt verbs, String,
// slog, text and JSON marshaling) yields "****"; only Reveal returns the value.
type APIKey struct {
	value string
}

// NewAPIKey wraps v as an APIKey.
func NewAPIKey(v string) APIKey {
	return APIKey{value: v}
}

// IsSet reports whether a key is configured.
func (k APIKey) IsSet() bool {
	return k.value != ""
}

// Reveal returns the raw key for the Authorization header.
func (k APIKey) Reveal() string {
	return k.value
}

// String returns "****".
func (k APIKey) String() string {
	return redacted
}

// GoString returns "****".
func (k APIKey) GoString() string {
	return redacted
}

// Format writes "****" for every fmt verb.
func (k APIKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, redacted)
}

// LogValue returns "****" for slog.
func (k APIKey) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

// MarshalText returns "****".
func (k APIKey) MarshalText() ([]byte, error) {
	return []byte(redacted), nil
}

// Config is the validated LLM gateway configuration.
type Config struct {
	// Enabled turns the gateway on. When false every call fails with unavailable.
	Enabled bool
	// BaseURL is the OpenAI-compatible API root; requests go to BaseURL + /chat/completions.
	BaseURL *url.URL
	// Model is the model name sent with every request.
	Model string
	// APIKey is sent as "Authorization: Bearer <key>" when set.
	APIKey APIKey
	// Timeout bounds one HTTP exchange (connect, send, and receive).
	Timeout time.Duration
	// MaxConcurrency is the process-wide limit of in-flight LLM requests.
	MaxConcurrency int
	// MaxOutputTokens caps the output token limit sent with each request.
	MaxOutputTokens int
	// MaxPromptBytes caps the UTF-8 byte size of all masked message contents.
	MaxPromptBytes int
	// MaxTokensParam selects the request key for the output token limit.
	MaxTokensParam MaxTokensParam
	// PricingFile is the optional pricing table path (see LoadPricing).
	PricingFile string
}

// DefaultConfig returns the configuration used when no variable is set (LLM disabled).
func DefaultConfig() Config {
	return Config{
		Timeout:         DefaultTimeout,
		MaxConcurrency:  DefaultMaxConcurrency,
		MaxOutputTokens: DefaultMaxOutputTokens,
		MaxPromptBytes:  DefaultMaxPromptBytes,
		MaxTokensParam:  ParamMaxTokens,
	}
}

// LoadConfig reads and validates the WK_LLM_* variables through lookup.
// Every error names the offending variable and never contains the API key.
func LoadConfig(lookup func(string) (string, bool)) (Config, error) {
	get := func(key string) string {
		v, _ := lookup(key)
		return strings.TrimSpace(v)
	}
	var errs []error
	cfg := DefaultConfig()

	if raw := get(EnvEnabled); raw != "" {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s must be true or false", EnvEnabled))
		}
		cfg.Enabled = enabled
	}

	if raw := get(EnvBaseURL); raw != "" {
		u, err := parseBaseURL(raw)
		if err != nil {
			errs = append(errs, err)
		}
		cfg.BaseURL = u
	} else if cfg.Enabled {
		errs = append(errs, fmt.Errorf("%s is required when %s is true", EnvBaseURL, EnvEnabled))
	}

	cfg.Model = get(EnvModel)
	if cfg.Model == "" && cfg.Enabled {
		errs = append(errs, fmt.Errorf("%s is required when %s is true", EnvModel, EnvEnabled))
	}

	cfg.APIKey = NewAPIKey(get(EnvAPIKey))

	positive := func(name string, maxValue int64, target *int) {
		raw := get(name)
		if raw == "" {
			return
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 || n > maxValue {
			errs = append(errs, fmt.Errorf("%s must be a positive integer no greater than %d", name, maxValue))
			return
		}
		*target = int(n)
	}
	timeoutSeconds := int(DefaultTimeout / time.Second)
	positive(EnvTimeoutSeconds, maxTimeoutSeconds, &timeoutSeconds)
	cfg.Timeout = time.Duration(timeoutSeconds) * time.Second
	positive(EnvMaxConcurrency, math.MaxInt32, &cfg.MaxConcurrency)
	positive(EnvMaxOutputTokens, math.MaxInt32, &cfg.MaxOutputTokens)
	positive(EnvMaxPromptBytes, math.MaxInt32, &cfg.MaxPromptBytes)

	if raw := get(EnvMaxTokensParam); raw != "" {
		cfg.MaxTokensParam = MaxTokensParam(raw)
		if !cfg.MaxTokensParam.valid() {
			errs = append(errs, fmt.Errorf("%s must be %s or %s", EnvMaxTokensParam, ParamMaxTokens, ParamMaxCompletionTokens))
		}
	}

	cfg.PricingFile = get(EnvPricingFile)

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

// parseBaseURL accepts an absolute http or https URL with a host and without
// user info, query, or fragment. The error never repeats the value because it
// may contain credentials.
func parseBaseURL(raw string) (*url.URL, error) {
	invalid := fmt.Errorf("%s must be an absolute http or https URL with a host and without user info, query, or fragment", EnvBaseURL)
	if strings.ContainsAny(raw, "?#") {
		return nil, invalid
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, invalid
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.Hostname() == "" || u.User != nil {
		return nil, invalid
	}
	return u, nil
}

// PlaintextAPIKey reports whether the API key would be sent over plain http.
func (c Config) PlaintextAPIKey() bool {
	return c.Enabled && c.APIKey.IsSet() && c.BaseURL != nil && c.BaseURL.Scheme == "http"
}

// LogValue describes the configuration without the API key.
func (c Config) LogValue() slog.Value {
	baseURL := ""
	if c.BaseURL != nil {
		baseURL = c.BaseURL.String()
	}
	return slog.GroupValue(
		slog.Bool("enabled", c.Enabled),
		slog.String("base_url", baseURL),
		slog.String("model", c.Model),
		slog.Bool("api_key_set", c.APIKey.IsSet()),
		slog.Duration("timeout", c.Timeout),
		slog.Int("max_concurrency", c.MaxConcurrency),
		slog.Int("max_output_tokens", c.MaxOutputTokens),
		slog.Int("max_prompt_bytes", c.MaxPromptBytes),
		slog.String("max_tokens_param", string(c.MaxTokensParam)),
		slog.String("pricing_file", c.PricingFile),
	)
}
