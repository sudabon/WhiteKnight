package plan_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
)

func newHostPatternScope(t *testing.T, domains ...string) plan.ScopeChecker {
	t.Helper()
	parsed := make([]project.HostPattern, 0, len(domains))
	for _, raw := range domains {
		p, err := project.ParseHostPattern(raw)
		if err != nil {
			t.Fatalf("ParseHostPattern(%q): %v", raw, err)
		}
		parsed = append(parsed, p)
	}
	return plan.ScopeCheckerFunc(func(_ context.Context, _ uuid.UUID, rawURL string) (bool, string, error) {
		u, err := url.Parse(rawURL)
		if err != nil {
			return false, "invalid_url", nil
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return false, "scheme_not_allowed", nil
		}
		if u.User != nil || u.Host == "" {
			return false, "invalid_url", nil
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		for _, p := range parsed {
			switch p.Kind {
			case project.HostPatternExact, project.HostPatternIP:
				if host == p.Value {
					return true, "", nil
				}
			case project.HostPatternSuffix:
				if strings.HasSuffix(host, p.Value[1:]) {
					return true, "", nil
				}
			}
		}
		return false, "host_not_allowed", nil
	})
}

func TestResolveBaseURL(t *testing.T) {
	ctx := context.Background()
	projectID := uuid.New()

	cases := []struct {
		name           string
		servers        []model.Server
		startURL       string
		allowedDomains []string
		wantURL        string
		wantOutOfScope bool
		wantHostInMsg  []string
	}{
		{
			name: "adopt_first_in_scope_server",
			servers: []model.Server{
				{URL: "https://staging.other.net", ResolvedURL: "https://staging.other.net", Host: "staging.other.net"},
				{URL: "https://api.example.com/v1", ResolvedURL: "https://api.example.com/v1", Host: "api.example.com", BasePath: "/v1"},
			},
			startURL:       "https://app.example.com/login",
			allowedDomains: []string{"api.example.com"},
			wantURL:        "https://api.example.com/v1",
		},
		{
			name: "fallback_to_start_url_origin",
			servers: []model.Server{
				{URL: "https://staging.other.net", ResolvedURL: "https://staging.other.net", Host: "staging.other.net"},
			},
			startURL:       "https://app.example.com/login",
			allowedDomains: []string{"app.example.com"},
			wantURL:        "https://app.example.com",
		},
		{
			name: "relative_server_resolved_against_start_url_origin",
			servers: []model.Server{
				{URL: "/api", ResolvedURL: "/api", Host: "", BasePath: "/api"},
			},
			startURL:       "https://api.example.com/",
			allowedDomains: []string{"api.example.com"},
			wantURL:        "https://api.example.com/api",
		},
		{
			name: "suffix_does_not_match_apex",
			servers: []model.Server{
				{URL: "https://example.com", ResolvedURL: "https://example.com", Host: "example.com"},
			},
			startURL:       "https://example.com/",
			allowedDomains: []string{"*.example.com"},
			wantOutOfScope: true,
			wantHostInMsg:  []string{"example.com"},
		},
		{
			name: "per_operation_server_override",
			servers: []model.Server{
				{URL: "https://reports.example.com", ResolvedURL: "https://reports.example.com", Host: "reports.example.com", Level: model.ServerLevelOperation},
			},
			startURL:       "https://api.example.com/",
			allowedDomains: []string{"api.example.com", "reports.example.com"},
			wantURL:        "https://reports.example.com",
		},
		{
			name: "strip_default_https_port_and_trailing_slash",
			servers: []model.Server{
				{URL: "HTTPS://API.EXAMPLE.COM:443/v1/", ResolvedURL: "HTTPS://API.EXAMPLE.COM:443/v1/", Host: "api.example.com"},
			},
			startURL:       "https://api.example.com/",
			allowedDomains: []string{"api.example.com"},
			wantURL:        "https://api.example.com/v1",
		},
		{
			name: "preserve_non_default_port",
			servers: []model.Server{
				{URL: "https://api.example.com:8443/v2/", ResolvedURL: "https://api.example.com:8443/v2/", Host: "api.example.com"},
			},
			startURL:       "https://api.example.com/",
			allowedDomains: []string{"api.example.com"},
			wantURL:        "https://api.example.com:8443/v2",
		},
		{
			name: "reject_userinfo_server_and_fallback_to_start_url",
			servers: []model.Server{
				{URL: "https://user:pass@api.example.com/v1", ResolvedURL: "https://user:pass@api.example.com/v1", Host: "api.example.com"},
			},
			startURL:       "https://api.example.com/home",
			allowedDomains: []string{"api.example.com"},
			wantURL:        "https://api.example.com",
		},
		{
			name: "reject_userinfo_server_out_of_scope_when_start_disallowed",
			servers: []model.Server{
				{URL: "https://user:pass@api.example.com/v1", ResolvedURL: "https://user:pass@api.example.com/v1", Host: "api.example.com"},
			},
			startURL:       "https://other.example.net/",
			allowedDomains: []string{"api.example.com"},
			wantOutOfScope: true,
			wantHostInMsg:  []string{"api.example.com", "other.example.net"},
		},
		{
			name: "ipv4_literal_allowed",
			servers: []model.Server{
				{URL: "http://127.0.0.1:8080/api", ResolvedURL: "http://127.0.0.1:8080/api", Host: "127.0.0.1"},
			},
			startURL:       "http://127.0.0.1:8080/",
			allowedDomains: []string{"127.0.0.1"},
			wantURL:        "http://127.0.0.1:8080/api",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolver := plan.NewBaseURLResolver(newHostPatternScope(t, tc.allowedDomains...))
			got, err := resolver.Resolve(ctx, projectID, tc.servers, tc.startURL)
			if tc.wantOutOfScope {
				var oos *plan.OutOfScopeError
				if !errors.As(err, &oos) {
					t.Fatalf("Resolve() err = %v, want *OutOfScopeError", err)
				}
				for _, h := range tc.wantHostInMsg {
					if !strings.Contains(oos.Error(), h) {
						t.Errorf("OutOfScopeError = %q, want host %q", oos.Error(), h)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve() unexpected error: %v", err)
			}
			if got.String() != tc.wantURL {
				t.Errorf("Resolve() = %q, want %q", got.String(), tc.wantURL)
			}
		})
	}
}
