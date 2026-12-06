package plan

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/model"
)

// OutOfScopeError indicates that no server URL or start_url origin satisfied
// the scheme, userinfo, and project allowlist rules.
type OutOfScopeError struct {
	CheckedHosts []string
}

func (e *OutOfScopeError) Error() string {
	if len(e.CheckedHosts) == 0 {
		return "no in-scope base URL found"
	}
	return fmt.Sprintf("no in-scope base URL found; checked hosts: %s", strings.Join(e.CheckedHosts, ", "))
}

// BaseURLResolver selects and normalizes the target base URL for a candidate.
type BaseURLResolver struct {
	scope ScopeChecker
}

// NewBaseURLResolver creates a BaseURLResolver using scope for allowlist checks.
func NewBaseURLResolver(scope ScopeChecker) *BaseURLResolver {
	return &BaseURLResolver{scope: scope}
}

// Resolve inspects servers in declaration order (resolving relative URLs against
// startURL's origin) and finally falls back to startURL's origin. It returns the
// first normalized URL permitted by ScopeChecker, or *OutOfScopeError if none match.
func (r *BaseURLResolver) Resolve(
	ctx context.Context,
	projectID uuid.UUID,
	servers []model.Server,
	startURL string,
) (*url.URL, error) {
	if r == nil || r.scope == nil {
		return nil, errors.New("plan: scope checker is required")
	}

	startOrigin, hasStartOrigin := parseOrigin(startURL)

	var checkedHosts []string
	recordHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || slices.Contains(checkedHosts, h) {
			return
		}
		checkedHosts = append(checkedHosts, h)
	}

	tryCandidate := func(u *url.URL) (*url.URL, bool, error) {
		norm, host, ok := normalizeBaseURL(u)
		if host != "" {
			recordHost(host)
		}
		if !ok {
			return nil, false, nil
		}
		allowed, _, err := r.scope.Precheck(ctx, projectID, norm.String())
		if err != nil {
			return nil, false, fmt.Errorf("plan: precheck base url: %w", err)
		}
		if !allowed {
			return nil, false, nil
		}
		return norm, true, nil
	}

	for _, srv := range servers {
		raw := strings.TrimSpace(srv.ResolvedURL)
		if raw == "" {
			raw = strings.TrimSpace(srv.URL)
		}
		if raw == "" {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if srv.Host == "" && !parsed.IsAbs() {
			if !hasStartOrigin {
				continue
			}
			parsed = startOrigin.ResolveReference(parsed)
		}
		if norm, ok, err := tryCandidate(parsed); err != nil {
			return nil, err
		} else if ok {
			return norm, nil
		}
	}

	if hasStartOrigin {
		originOnly := &url.URL{
			Scheme: startOrigin.Scheme,
			Host:   startOrigin.Host,
		}
		if norm, ok, err := tryCandidate(originOnly); err != nil {
			return nil, err
		} else if ok {
			return norm, nil
		}
	} else if u, err := url.Parse(strings.TrimSpace(startURL)); err == nil {
		if h := u.Hostname(); h != "" {
			recordHost(h)
		}
	}

	return nil, &OutOfScopeError{CheckedHosts: checkedHosts}
}

func parseOrigin(raw string) (*url.URL, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.User != nil {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, false
	}
	if u.Hostname() == "" || u.Opaque != "" {
		return nil, false
	}
	return &url.URL{
		Scheme: scheme,
		Host:   u.Host,
	}, true
}

func normalizeBaseURL(u *url.URL) (*url.URL, string, bool) {
	if u == nil {
		return nil, "", false
	}
	scheme := strings.ToLower(u.Scheme)
	rawHost := strings.ToLower(u.Hostname())
	if scheme != "http" && scheme != "https" {
		return nil, rawHost, false
	}
	if u.Opaque != "" || u.User != nil || rawHost == "" {
		return nil, rawHost, false
	}

	host := rawHost
	if strings.HasPrefix(u.Host, "[") {
		host = "[" + rawHost + "]"
	} else if strings.Contains(rawHost, ":") {
		return nil, rawHost, false
	}

	if port := u.Port(); port != "" {
		num, err := strconv.ParseUint(port, 10, 16)
		if err != nil || num == 0 {
			return nil, rawHost, false
		}
		isDefault := (scheme == "http" && num == 80) || (scheme == "https" && num == 443)
		if !isDefault {
			host += ":" + strconv.FormatUint(num, 10)
		}
	}

	cleanPath := strings.TrimRight(u.Path, "/")
	if cleanPath != "" && !strings.HasPrefix(cleanPath, "/") {
		cleanPath = "/" + cleanPath
	}

	return &url.URL{
		Scheme: scheme,
		Host:   host,
		Path:   cleanPath,
	}, rawHost, true
}
