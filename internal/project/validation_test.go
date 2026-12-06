package project

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/apierr"
)

func TestParseMetadata_ValidAndErrorsCollected(t *testing.T) {
	t.Run("valid_defaults", func(t *testing.T) {
		raw := []byte(`{
			"name": "  shop-api  ",
			"start_url": "https://shop.example.com/",
			"allowed_api_domains": ["API.Example.com.", "*.example.com", "10.0.0.5", "api.example.com"]
		}`)
		m, err := ParseMetadata(raw)
		if err != nil {
			t.Fatalf("ParseMetadata unexpected error: %v", err)
		}
		if m.Name != "shop-api" {
			t.Errorf("Name = %q, want shop-api", m.Name)
		}
		if m.RateLimitRPS != 5 || m.MaxConcurrency != 2 || m.RequestTimeoutSeconds != 30 {
			t.Errorf("defaults = (%v, %d, %d), want (5, 2, 30)", m.RateLimitRPS, m.MaxConcurrency, m.RequestTimeoutSeconds)
		}
		if len(m.AllowedInternalCIDRs) != 0 {
			t.Errorf("AllowedInternalCIDRs = %v, want empty", m.AllowedInternalCIDRs)
		}
		wantDomains := []string{"api.example.com", "*.example.com", "10.0.0.5"}
		if strings.Join(m.AllowedAPIDomains, ",") != strings.Join(wantDomains, ",") {
			t.Errorf("AllowedAPIDomains = %v, want %v", m.AllowedAPIDomains, wantDomains)
		}
	})

	t.Run("unknown_key_allowed_domains", func(t *testing.T) {
		raw := []byte(`{
			"name": "shop-api",
			"start_url": "https://shop.example.com/",
			"allowed_api_domains": ["api.example.com"],
			"allowed_domains": ["legacy.example.com"]
		}`)
		_, err := ParseMetadata(raw)
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Status != 422 || ae.Code != apierr.CodeInvalidRequest {
			t.Fatalf("err = %v, want 422 invalid_request", err)
		}
		if len(ae.Details) != 1 || ae.Details[0].Field != "allowed_domains" {
			t.Fatalf("details = %+v, want allowed_domains", ae.Details)
		}
	})

	t.Run("multiple_errors_collected", func(t *testing.T) {
		raw := []byte(`{
			"start_url": "https://shop.example.com/",
			"allowed_api_domains": ["api.example.com"],
			"max_concurrency": 99
		}`)
		_, err := ParseMetadata(raw)
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Status != 422 {
			t.Fatalf("err = %v, want 422", err)
		}
		if len(ae.Details) != 2 {
			t.Fatalf("len(details) = %d (%+v), want 2", len(ae.Details), ae.Details)
		}
		fields := map[string]bool{}
		for _, d := range ae.Details {
			fields[d.Field] = true
		}
		if !fields["name"] || !fields["max_concurrency"] {
			t.Errorf("expected name and max_concurrency in details, got %+v", ae.Details)
		}
	})

	t.Run("not_json_not_object_and_too_large", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			raw  []byte
		}{
			{"invalid_json", []byte(`{broken`)},
			{"json_array", []byte(`["not", "an", "object"]`)},
			{"json_null", []byte(`null`)},
			{"exceeds_64kib", append([]byte(`{"name":"`), append(make([]byte, MaxMetadataBytes+1), '"', '}')...)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := ParseMetadata(tc.raw)
				var ae *apierr.Error
				if !errors.As(err, &ae) || ae.Status != 422 {
					t.Errorf("%s: err = %v, want 422", tc.name, err)
				}
			})
		}
	})
}

func TestParseHostPattern(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		wantErr  bool
		wantKind HostPatternKind
		wantVal  string
	}{
		{name: "exact_normalized", input: "API.Example.com.", wantKind: HostPatternExact, wantVal: "api.example.com"},
		{name: "suffix_valid", input: "*.Example.COM.", wantKind: HostPatternSuffix, wantVal: "*.example.com"},
		{name: "suffix_three_labels", input: "*.api.example.co.jp", wantKind: HostPatternSuffix, wantVal: "*.api.example.co.jp"},
		{name: "punycode_accepted", input: "xn--bcher-kva.example.com", wantKind: HostPatternExact, wantVal: "xn--bcher-kva.example.com"},
		{name: "ipv4_accepted", input: "10.0.0.5", wantKind: HostPatternIP, wantVal: "10.0.0.5"},
		{name: "ipv6_accepted", input: "2001:0DB8::1", wantKind: HostPatternIP, wantVal: "2001:db8::1"},
		{name: "reject_empty", input: "", wantErr: true},
		{name: "reject_scheme", input: "https://api.example.com", wantErr: true},
		{name: "reject_port", input: "api.example.com:8443", wantErr: true},
		{name: "reject_path", input: "api.example.com/v1", wantErr: true},
		{name: "reject_userinfo", input: "user@api.example.com", wantErr: true},
		{name: "reject_space", input: "api.example.com ", wantErr: true},
		{name: "reject_star_only", input: "*", wantErr: true},
		{name: "reject_single_label_suffix", input: "*.com", wantErr: true},
		{name: "reject_public_suffix_co_jp", input: "*.co.jp", wantErr: true},
		{name: "reject_middle_wildcard", input: "api.*.example.com", wantErr: true},
		{name: "reject_partial_label_wildcard", input: "*api.example.com", wantErr: true},
		{name: "reject_double_wildcard", input: "*.*.example.com", wantErr: true},
		{name: "reject_wildcard_ip", input: "*.10.0.0.1", wantErr: true},
		{name: "reject_zoned_ipv6", input: "fe80::1%eth0", wantErr: true},
		{name: "reject_label_64_chars", input: strings.Repeat("a", 64) + ".example.com", wantErr: true},
		{name: "reject_name_254_chars", input: strings.Repeat("a.", 127) + "b", wantErr: true},
		{name: "reject_non_ascii", input: "例え.jp", wantErr: true},
		{name: "reject_leading_hyphen", input: "-bad.example.com", wantErr: true},
		{name: "reject_underscore", input: "bad_host.example.com", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseHostPattern(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Errorf("ParseHostPattern(%q) succeeded with %+v, want error", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseHostPattern(%q) unexpected error: %v", tc.input, err)
			}
			if got.Kind != tc.wantKind || got.Value != tc.wantVal {
				t.Errorf("ParseHostPattern(%q) = %+v, want {%s %q}", tc.input, got, tc.wantKind, tc.wantVal)
			}
		})
	}

	t.Run("count_bounds_0_and_101", func(t *testing.T) {
		if _, _, details := ParseAllowedAPIDomains(nil); len(details) == 0 {
			t.Error("expected error for 0 domains")
		}
		many := make([]string, 101)
		for i := range many {
			many[i] = fmt.Sprintf("h%d.example.com", i)
		}
		if _, _, details := ParseAllowedAPIDomains(many); len(details) == 0 {
			t.Error("expected error for 101 domains")
		}
	})
}

func TestParseInternalCIDRs(t *testing.T) {
	t.Run("masks_and_deduplicates", func(t *testing.T) {
		cidrs, prefixes, details := ParseInternalCIDRs([]string{"172.18.5.9/16", "172.18.0.0/16", "10.1.2.3/8", "fd00::1234/64"})
		if len(details) != 0 {
			t.Fatalf("unexpected details: %+v", details)
		}
		want := []string{"172.18.0.0/16", "10.0.0.0/8", "fd00::/64"}
		if strings.Join(cidrs, ",") != strings.Join(want, ",") || len(prefixes) != 3 {
			t.Errorf("got %v, want %v", cidrs, want)
		}
	})

	t.Run("rejects_zero_prefix_and_bare_ip_and_over_32", func(t *testing.T) {
		for _, bad := range []string{"0.0.0.0/0", "::/0", "127.0.0.1", "not-a-cidr"} {
			_, _, details := ParseInternalCIDRs([]string{bad})
			if len(details) == 0 {
				t.Errorf("expected error for CIDR %q", bad)
			}
		}
		many := make([]string, 33)
		for i := range many {
			many[i] = fmt.Sprintf("10.0.%d.0/24", i)
		}
		if _, _, details := ParseInternalCIDRs(many); len(details) == 0 {
			t.Error("expected error for 33 CIDRs")
		}
	})
}

func TestValidateName(t *testing.T) {
	if got, err := ValidateName("  my-app  "); err != nil || got != "my-app" {
		t.Fatalf("ValidateName valid = (%q, %v)", got, err)
	}
	for _, bad := range []string{"", "   ", strings.Repeat("x", 101), "line\nbreak", "tab\there"} {
		if _, err := ValidateName(bad); err == nil {
			t.Errorf("ValidateName(%q) succeeded, want error", bad)
		}
	}
}

func TestValidateStartURL(t *testing.T) {
	for _, good := range []string{"https://shop.example.com/", "http://127.0.0.1:8080/api", "https://[2001:db8::1]:8443/"} {
		if _, err := ValidateStartURL(good); err != nil {
			t.Errorf("ValidateStartURL(%q) unexpected error: %v", good, err)
		}
	}

	secretPass := "SuperSecretPassword999"
	userinfoURL := "https://user:" + secretPass + "@shop.example.com/"
	_, err := ValidateStartURL(userinfoURL)
	if err == nil {
		t.Fatal("expected error for userinfo URL")
	}
	if strings.Contains(err.Error(), secretPass) {
		t.Errorf("error message leaked password: %v", err)
	}

	longURL := "https://shop.example.com/" + strings.Repeat("a", 2049)
	for _, bad := range []string{
		"ftp://shop.example.com/",
		"javascript:alert(1)",
		longURL,
		"https:///no-host",
		"/relative/path",
	} {
		if _, err := ValidateStartURL(bad); err == nil {
			t.Errorf("ValidateStartURL(%q) succeeded, want error", bad)
		}
	}
}

func TestNumericSettings(t *testing.T) {
	base := func(extra string) []byte {
		return []byte(`{"name":"app","start_url":"https://a.example.com/","allowed_api_domains":["a.example.com"]` + extra + `}`)
	}

	// Boundary values accepted.
	for _, valid := range []string{
		`,"rate_limit_rps":0.1,"max_concurrency":1,"request_timeout_seconds":1`,
		`,"rate_limit_rps":50,"max_concurrency":16,"request_timeout_seconds":300`,
	} {
		if _, err := ParseMetadata(base(valid)); err != nil {
			t.Errorf("boundary %s rejected: %v", valid, err)
		}
	}

	// Out-of-range, decimals for integers, and string types rejected.
	for _, invalid := range []string{
		`,"rate_limit_rps":0`,
		`,"rate_limit_rps":50.1`,
		`,"rate_limit_rps":"5"`,
		`,"max_concurrency":0`,
		`,"max_concurrency":17`,
		`,"max_concurrency":2.5`,
		`,"max_concurrency":"2"`,
		`,"request_timeout_seconds":0`,
		`,"request_timeout_seconds":301`,
		`,"request_timeout_seconds":30.5`,
		`,"request_timeout_seconds":"30"`,
	} {
		if _, err := ParseMetadata(base(invalid)); err == nil {
			t.Errorf("invalid setting %s was accepted", invalid)
		}
	}
}
