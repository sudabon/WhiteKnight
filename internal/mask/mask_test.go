package mask_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/mask"
)

type staticSource struct {
	secrets []string
	err     error
}

func (s staticSource) Secrets(context.Context, uuid.UUID) ([]string, error) {
	return s.secrets, s.err
}

func TestMasker_Headers(t *testing.T) {
	pm := mask.WithSecrets(nil)
	in := http.Header{
		"Authorization":       {"Bearer abc123"},
		"Proxy-Authorization": {"Basic Zm9vOmJhcg=="},
		"Cookie":              {"sid=xyz"},
		"Set-Cookie":          {"sid=xyz; Path=/", "other=1"},
		"X-Api-Key":           {"k-1"},
		"X-API_KEY":           {"k-2"},
		"Apikey":              {"k-3"},
		"X-Auth-Token":        {"a-very-long-token-value-that-should-not-leak-its-length"},
		"X-Client-Secret":     {"s"},
		"Content-Type":        {"application/json"},
		"X-Request-Id":        {"req-1"},
	}
	out := pm.Header(in)

	for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "X-API_KEY", "Apikey", "X-Auth-Token", "X-Client-Secret"} {
		for i, v := range out[name] {
			if v != mask.Replacement {
				t.Errorf("%s[%d] = %q, want %q", name, i, v, mask.Replacement)
			}
		}
		if len(out[name]) != len(in[name]) {
			t.Errorf("%s value count = %d, want %d", name, len(out[name]), len(in[name]))
		}
	}
	// The replacement is identical regardless of the original length.
	if out.Get("X-Auth-Token") != out.Get("X-Client-Secret") {
		t.Errorf("replacement differs by original length: %q vs %q", out.Get("X-Auth-Token"), out.Get("X-Client-Secret"))
	}
	if got := out.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want unchanged", got)
	}
	if got := out.Get("X-Request-Id"); got != "req-1" {
		t.Errorf("X-Request-Id = %q, want unchanged", got)
	}
	// The input is not modified.
	if in.Get("Authorization") != "Bearer abc123" {
		t.Errorf("input header was modified")
	}
	if mask.WithSecrets(nil).Header(nil) != nil {
		t.Errorf("Header(nil) should be nil")
	}
}

func TestMasker_QueryParams(t *testing.T) {
	pm := mask.WithSecrets(nil)
	cases := []struct {
		in   string
		want string
	}{
		{"https://api.example.com/v1?access_token=abc&page=2", "https://api.example.com/v1?access_token=****&page=2"},
		{"https://api.example.com/v1?page=2&API_KEY=a-much-longer-value&x=1", "https://api.example.com/v1?page=2&API_KEY=****&x=1"},
		{"https://api.example.com/v1?apikey=z&client_secret=q", "https://api.example.com/v1?apikey=****&client_secret=****"},
		{"https://api.example.com/v1?api%2Dkey=z", "https://api.example.com/v1?api%2Dkey=****"},
		{"https://api.example.com/v1?q=hello+world&sort=asc", "https://api.example.com/v1?q=hello+world&sort=asc"},
		{"https://user:pw@api.example.com/", "https://user:****@api.example.com/"},
	}
	for _, tc := range cases {
		if got := pm.URL(tc.in); got != tc.want {
			t.Errorf("URL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMasker_RegisteredSecrets(t *testing.T) {
	m := mask.New(staticSource{secrets: []string{"tok-userA-001", "p@ss word/\"x\"<y>"}})
	pm, err := m.ForProject(context.Background(), uuid.New())
	if err != nil {
		t.Fatalf("ForProject: %v", err)
	}

	body, err := json.Marshal(map[string]string{"token": "tok-userA-001", "note": "keep me", "pw": "p@ss word/\"x\"<y>"})
	if err != nil {
		t.Fatal(err)
	}
	maskedBody := string(pm.Bytes(body))
	if strings.Contains(maskedBody, "tok-userA-001") || strings.Contains(maskedBody, "p@ss") {
		t.Fatalf("secret remained in body: %s", maskedBody)
	}
	if !strings.Contains(maskedBody, `"note":"keep me"`) || !strings.Contains(maskedBody, `"token":"****"`) {
		t.Fatalf("unexpected masked body: %s", maskedBody)
	}

	rawURL := "https://api.example.com/orders?owner=tok-userA-001&pw=" + url.QueryEscape("p@ss word/\"x\"<y>") + "&page=2"
	maskedURL := pm.URL(rawURL)
	if strings.Contains(maskedURL, "tok-userA-001") || strings.Contains(maskedURL, "p%40ss") {
		t.Fatalf("secret remained in URL: %s", maskedURL)
	}
	if maskedURL != "https://api.example.com/orders?owner=****&pw=****&page=2" {
		t.Fatalf("URL = %q", maskedURL)
	}

	pathURL := "https://api.example.com/users/" + url.PathEscape("p@ss word/\"x\"<y>") + "/x"
	if got := pm.URL(pathURL); strings.Contains(got, "ss%20word") {
		t.Fatalf("path-escaped secret remained: %s", got)
	}

	h := pm.Header(http.Header{"X-Owner": {"owner tok-userA-001"}})
	if got := h.Get("X-Owner"); got != "owner ****" {
		t.Fatalf("header = %q", got)
	}
	if got := pm.String("--user tok-userA-001 --flag"); got != "--user **** --flag" {
		t.Fatalf("String = %q", got)
	}
	if got := pm.String("nothing secret here"); got != "nothing secret here" {
		t.Fatalf("String changed non-secret text: %q", got)
	}
}

func TestMasker_LongestSecretFirst(t *testing.T) {
	pm := mask.WithSecrets([]string{"abc", "abcdef-long"})
	if got := pm.String("x abcdef-long y abc"); got != "x **** y ****" {
		t.Fatalf("String = %q, want no fragments", got)
	}
}

func TestMasker_SecretSourceErrorFailsClosed(t *testing.T) {
	m := mask.New(staticSource{err: errors.New("vault unavailable")})
	pm, err := m.ForProject(context.Background(), uuid.New())
	if err == nil || pm != nil {
		t.Fatalf("ForProject = %v, %v; want error", pm, err)
	}
	if !errors.Is(err, mask.ErrSecretSource) {
		t.Fatalf("error %v does not wrap ErrSecretSource", err)
	}
}

func TestMasker_NoSecretsDefault(t *testing.T) {
	pm, err := mask.New(nil).ForProject(context.Background(), uuid.New())
	if err != nil {
		t.Fatalf("ForProject: %v", err)
	}
	if got := pm.String("abc"); got != "abc" {
		t.Fatalf("String = %q", got)
	}
}
