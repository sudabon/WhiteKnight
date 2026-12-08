package plan_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/plan"
)

func TestRenderDryRun(t *testing.T) {
	const secret = "secret-token-A"
	pm := mask.WithSecrets([]string{secret})

	binaryBody := []byte{0xff, 0xfe, 0x00, 0x01}

	reqs := []checks.PlannedRequest{
		{
			AuthCtx: "userA",
			Method:  "POST",
			URL:     "https://api.example.com/v1/orders?api_key=leakme&q=ok",
			Headers: map[string]string{
				"X-Trace": "t-1",
				"X-Token": "must-mask",
			},
			Body: []byte(`{"leak":"` + secret + `","ok":true}`),
			Note: "request as userA",
		},
		{
			AuthCtx: "anonymous",
			Method:  "GET",
			URL:     "https://api.example.com/v1/public",
			Headers: map[string]string{"Accept": "application/json"},
			Body:    binaryBody,
			Note:    "binary body request",
		},
	}

	creds := []plan.CredBinding{
		{
			AuthCtx: "userA",
			Headers: []plan.HeaderDisplay{
				{Name: "Authorization", Value: "Bearer {{auth:userA}}"},
			},
		},
	}

	rendered := plan.Render(pm, reqs, creds)
	if len(rendered) != 2 {
		t.Fatalf("len(rendered) = %d, want 2", len(rendered))
	}

	// First request: userA placeholder header present and NOT clobbered to ****.
	r0 := rendered[0]
	foundPlaceholder := false
	for _, h := range r0.Headers {
		if h.Name == "Authorization" && h.Placeholder {
			foundPlaceholder = true
			if !strings.Contains(h.Value, "{{auth:userA}}") {
				t.Errorf("placeholder value = %q, want {{auth:userA}}", h.Value)
			}
			if h.Value == mask.Replacement {
				t.Errorf("placeholder header was clobbered to ****")
			}
		}
		if h.Name == "X-Token" && h.Value != mask.Replacement {
			t.Errorf("sensitive plan header X-Token = %q, want ****", h.Value)
		}
	}
	if !foundPlaceholder {
		t.Fatalf("expected Authorization placeholder header in %+v", r0.Headers)
	}
	if r0.BodyEncoding != "utf8" {
		t.Errorf("r0.BodyEncoding = %q, want utf8", r0.BodyEncoding)
	}
	if r0.Body != `{"leak":"****","ok":true}` {
		t.Errorf("r0.Body = %q, want masked secret", r0.Body)
	}
	if !strings.Contains(r0.URL, "api_key=****") {
		t.Errorf("r0.URL = %q, want api_key masked", r0.URL)
	}

	// Second request: anonymous has no placeholder headers; invalid UTF-8 body becomes base64.
	r1 := rendered[1]
	for _, h := range r1.Headers {
		if h.Placeholder {
			t.Errorf("anonymous request must not have placeholder header: %+v", h)
		}
	}
	if r1.BodyEncoding != "base64" {
		t.Errorf("r1.BodyEncoding = %q, want base64", r1.BodyEncoding)
	}
	wantB64 := base64.StdEncoding.EncodeToString(binaryBody)
	if r1.Body != wantB64 {
		t.Errorf("r1.Body = %q, want %q", r1.Body, wantB64)
	}

	// Whole JSON output must not contain secret-token-A.
	rawJSON, err := json.Marshal(rendered)
	if err != nil {
		t.Fatalf("marshal rendered: %v", err)
	}
	if strings.Contains(string(rawJSON), secret) {
		t.Fatalf("rendered output leaked secret %q: %s", secret, rawJSON)
	}
}
