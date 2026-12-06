package checks

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sudabon/whiteknight/internal/model"
)

const authMarker = "{{auth:"

// PlanOption configures limits for RunPlan.
type PlanOption func(*Limits)

// WithLimits overrides the plan validation limits.
func WithLimits(limits Limits) PlanOption {
	return func(out *Limits) { *out = limits }
}

// RunPlan invokes the Check's dry-run phase and validates its complete plan.
func RunPlan(ctx context.Context, check Check, candidate Candidate, env *TargetEnv, opts ...PlanOption) (result []PlannedRequest, err error) {
	var class model.VulnClass
	defer func() {
		if recover() != nil {
			result = nil
			err = fmt.Errorf("Check %q (%T): panic during Plan", class, check)
		}
	}()

	class = check.Class()
	if !class.Valid() || candidate.Class != class {
		return nil, fmt.Errorf("Check class %q does not match valid candidate class %q", class, candidate.Class)
	}
	plan, err := check.Plan(ctx, candidate, env)
	if err != nil {
		var notPlannable *NotPlannableError
		if errors.As(err, &notPlannable) {
			return nil, err
		}
		return nil, fmt.Errorf("Check %q Plan: %w", class, err)
	}
	var limits Limits
	for _, opt := range opts {
		opt(&limits)
	}
	if validationErr := ValidatePlan(plan, env, limits); validationErr != nil {
		return nil, fmt.Errorf("Check %q Plan: %w", class, validationErr)
	}
	result = slices.Clone(plan)
	for i := range result {
		result[i].Headers = maps.Clone(result[i].Headers)
		result[i].Body = slices.Clone(result[i].Body)
	}
	return result, nil
}

// ValidatePlan checks a complete proposed plan against its target environment.
// Zero limits select the defaults for request count and request body size.
func ValidatePlan(plan []PlannedRequest, env *TargetEnv, limits Limits) error {
	if len(plan) == 0 {
		return &NotPlannableError{Reason: "計画リクエストが0件"}
	}
	if limits.MaxPlanRequests < 0 || limits.MaxPlanBodyBytes < 0 {
		return errors.New("plan limits must be nonnegative")
	}
	defaults := DefaultLimits()
	if limits.MaxPlanRequests == 0 {
		limits.MaxPlanRequests = defaults.MaxPlanRequests
	}
	if limits.MaxPlanBodyBytes == 0 {
		limits.MaxPlanBodyBytes = defaults.MaxPlanBodyBytes
	}
	if len(plan) > limits.MaxPlanRequests {
		return fmt.Errorf("plan request count exceeds the limit of %d", limits.MaxPlanRequests)
	}
	if env == nil || env.BaseURL == nil {
		return errors.New("target base URL is required")
	}
	baseURL, err := canonicalURL(env.BaseURL.String())
	if err != nil {
		return fmt.Errorf("target base URL: %w", err)
	}
	credentials := map[string]struct{}{"Authorization": {}, "Proxy-Authorization": {}, "Cookie": {}}
	for _, info := range env.AuthContexts {
		for _, name := range info.CredentialHeaders {
			credentials[textproto.CanonicalMIMEHeaderKey(name)] = struct{}{}
		}
	}
	for i, req := range plan {
		if err := validatePlannedRequest(req, env, baseURL, credentials, limits.MaxPlanBodyBytes); err != nil {
			return fmt.Errorf("plan request %d: %w", i, err)
		}
	}
	return nil
}

func validatePlannedRequest(req PlannedRequest, env *TargetEnv, base *url.URL, credentials map[string]struct{}, maxBodyBytes int) error {
	if _, ok := env.LookupAuthContext(req.AuthCtx); !ok {
		return errors.New("unknown auth context")
	}
	if strings.TrimSpace(req.Note) == "" {
		return errors.New("note must not be blank")
	}
	if len(req.Body) > maxBodyBytes {
		return fmt.Errorf("body size exceeds the limit of %d bytes", maxBodyBytes)
	}
	if err := validatePlanText(req); err != nil {
		return err
	}
	if _, err := canonicalMethod(req.Method); err != nil {
		return err
	}
	target, err := canonicalURL(req.URL)
	if err != nil {
		return err
	}
	if target.Scheme != base.Scheme || target.Host != base.Host {
		return errors.New("URL must be on the target origin")
	}
	basePath := path.Clean(base.Path)
	targetPath := path.Clean(target.Path)
	if strings.Contains(target.Path, "\\") || (targetPath != basePath && !strings.HasPrefix(targetPath, strings.TrimSuffix(basePath, "/")+"/")) {
		return errors.New("URL must be within the target base path")
	}
	headers, err := canonicalHeaders(req.Headers)
	if err != nil {
		return err
	}
	for _, header := range headers {
		if _, ok := credentials[header.Name]; ok {
			return fmt.Errorf("header %q must be set by the authentication harness", header.Name)
		}
		switch header.Name {
		case "Host", "Content-Length", "Transfer-Encoding", "Connection":
			return fmt.Errorf("header %q is forbidden in a plan", header.Name)
		}
	}
	return nil
}

func validatePlanText(req PlannedRequest) error {
	if !utf8.ValidString(req.AuthCtx) || !utf8.ValidString(req.Note) {
		return errors.New("auth context and Note must be valid UTF-8")
	}
	if strings.Contains(req.AuthCtx, authMarker) || strings.Contains(req.Note, authMarker) ||
		strings.Contains(req.URL, authMarker) || bytes.Contains(req.Body, []byte(authMarker)) {
		return errors.New("plan request contains reserved authentication marker")
	}
	return nil
}

type canonicalPlan struct {
	Version  int                `json:"v"`
	Requests []canonicalRequest `json:"requests"`
}

type canonicalRequest struct {
	AuthCtx string            `json:"auth_ctx"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers []canonicalHeader `json:"headers"`
	Body    string            `json:"body"`
	Note    string            `json:"note"`
}

type canonicalHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CanonicalPlan encodes plan data as versioned deterministic JSON for review and hashing.
func CanonicalPlan(plan []PlannedRequest) ([]byte, error) {
	normalized := canonicalPlan{Version: 1, Requests: make([]canonicalRequest, 0, len(plan))}
	for i, req := range plan {
		entry, err := canonicalizeRequest(req)
		if err != nil {
			return nil, fmt.Errorf("plan request %d: %w", i, err)
		}
		normalized.Requests = append(normalized.Requests, entry)
	}
	return json.Marshal(normalized)
}

func canonicalizeRequest(req PlannedRequest) (canonicalRequest, error) {
	if err := validatePlanText(req); err != nil {
		return canonicalRequest{}, err
	}
	method, err := canonicalMethod(req.Method)
	if err != nil {
		return canonicalRequest{}, err
	}
	target, err := canonicalURL(req.URL)
	if err != nil {
		return canonicalRequest{}, err
	}
	headers, err := canonicalHeaders(req.Headers)
	if err != nil {
		return canonicalRequest{}, err
	}
	return canonicalRequest{
		AuthCtx: req.AuthCtx,
		Method:  method,
		URL:     target.String(),
		Headers: headers,
		Body:    base64.StdEncoding.EncodeToString(req.Body),
		Note:    req.Note,
	}, nil
}

var httpToken = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

func canonicalMethod(raw string) (string, error) {
	if !httpToken.MatchString(raw) {
		return "", errors.New("invalid HTTP method")
	}
	method := strings.ToUpper(raw)
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method, nil
	default:
		return "", errors.New("HTTP method is not allowed in a plan")
	}
}

func canonicalURL(raw string) (*url.URL, error) {
	if !utf8.ValidString(raw) || strings.ContainsFunc(raw, unicode.IsSpace) {
		return nil, errors.New("URL contains invalid text")
	}
	target, err := url.Parse(raw)
	if err != nil {
		// url.Error can include credentials from the raw input.
		return nil, errors.New("URL must be a valid absolute HTTP or HTTPS URL")
	}
	target.Scheme = strings.ToLower(target.Scheme)
	host := strings.ToLower(target.Hostname())
	if host == "" || target.Opaque != "" || (target.Scheme != "http" && target.Scheme != "https") {
		return nil, errors.New("URL must be an absolute HTTP or HTTPS URL")
	}
	if target.User != nil || strings.Contains(raw, "#") {
		return nil, errors.New("URL must not include userinfo or a fragment")
	}
	if strings.HasPrefix(target.Host, "[") {
		host = "[" + host + "]"
	} else if strings.Contains(host, ":") {
		return nil, errors.New("URL host must use brackets for an IP literal with colons")
	}
	if port := target.Port(); port != "" {
		number, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || number == 0 {
			return nil, errors.New("URL port must be between 1 and 65535")
		}
		defaultPort := (target.Scheme == "http" && number == 80) || (target.Scheme == "https" && number == 443)
		if !defaultPort {
			host += ":" + strconv.FormatUint(number, 10)
		}
	}
	target.Host = host
	if target.Path == "" {
		target.Path = "/"
	}
	return target, nil
}

func canonicalHeaders(headers map[string]string) ([]canonicalHeader, error) {
	ordered := make([]canonicalHeader, 0, len(headers))
	for name, value := range headers {
		if !httpToken.MatchString(name) {
			return nil, errors.New("invalid HTTP header name")
		}
		name = textproto.CanonicalMIMEHeaderKey(name)
		if !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }) {
			return nil, fmt.Errorf("invalid HTTP header value for %q", name)
		}
		if strings.Contains(value, authMarker) {
			return nil, fmt.Errorf("header %q contains reserved authentication marker", name)
		}
		ordered = append(ordered, canonicalHeader{Name: name, Value: value})
	}
	slices.SortFunc(ordered, func(a, b canonicalHeader) int { return strings.Compare(a.Name, b.Name) })
	for i := 1; i < len(ordered); i++ {
		if ordered[i].Name == ordered[i-1].Name {
			return nil, fmt.Errorf("duplicate HTTP header %q", ordered[i].Name)
		}
	}
	return ordered, nil
}
