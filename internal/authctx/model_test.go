package authctx_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/sudabon/whiteknight/internal/authctx"
)

func TestSecret_NeverFormatsPlaintext(t *testing.T) {
	const marker = "SUPER-SECRET-MARKER-987654321"
	s := authctx.NewSecretString(marker)

	type wrapper struct {
		Secret authctx.Secret `json:"secret"`
	}
	w := wrapper{Secret: s}

	checks := map[string]string{
		"%s":         fmt.Sprintf("%s", s),
		"%v":         fmt.Sprintf("%v", s),
		"%+v":        fmt.Sprintf("%+v", s),
		"%#v":        fmt.Sprintf("%#v", s),
		"ptr_%v":     fmt.Sprintf("%v", &s),
		"ptr_%#v":    fmt.Sprintf("%#v", &s),
		"struct_%v":  fmt.Sprintf("%v", w),
		"struct_%+v": fmt.Sprintf("%+v", w),
		"struct_%#v": fmt.Sprintf("%#v", w),
		"String()":   s.String(),
		"GoString()": s.GoString(),
	}

	for name, out := range checks {
		if strings.Contains(out, marker) {
			t.Errorf("%s leaked plaintext marker: %q", name, out)
		}
		if !strings.Contains(out, "****") {
			t.Errorf("%s = %q, want to contain ****", name, out)
		}
	}

	rawJSON, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal(s): %v", err)
	}
	if string(rawJSON) != `"****"` {
		t.Errorf("json.Marshal(s) = %s, want %q", rawJSON, "****")
	}

	structJSON, err := json.Marshal(w)
	if err != nil {
		t.Fatalf("json.Marshal(w): %v", err)
	}
	if strings.Contains(string(structJSON), marker) || string(structJSON) != `{"secret":"****"}` {
		t.Errorf("json.Marshal(w) = %s, want {\"secret\":\"****\"}", structJSON)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("secret_test", "secret", s, "secret_ptr", &s)
	logOut := logBuf.String()
	if strings.Contains(logOut, marker) {
		t.Errorf("slog output leaked marker: %s", logOut)
	}
	if !strings.Contains(logOut, `"secret":"****"`) {
		t.Errorf("slog output = %s, want masked secret", logOut)
	}
}

func TestPreview_ByKind(t *testing.T) {
	tests := []struct {
		name       string
		kind       authctx.Kind
		ctxName    string
		headerName string
		cookieName string
		wantPrev   []authctx.HeaderPreview
		wantHdrs   []string
	}{
		{
			name:     "bearer",
			kind:     authctx.KindBearer,
			ctxName:  "userA",
			wantPrev: []authctx.HeaderPreview{{Name: "Authorization", Value: "Bearer {{auth:userA}}"}},
			wantHdrs: []string{"Authorization"},
		},
		{
			name:       "cookie",
			kind:       authctx.KindCookie,
			ctxName:    "userB",
			cookieName: "sid",
			wantPrev:   []authctx.HeaderPreview{{Name: "Cookie", Value: "sid={{auth:userB}}"}},
			wantHdrs:   []string{"Cookie"},
		},
		{
			name:       "apikey",
			kind:       authctx.KindAPIKey,
			ctxName:    "svc",
			headerName: "X-API-Key",
			wantPrev:   []authctx.HeaderPreview{{Name: "X-API-Key", Value: "{{auth:svc}}"}},
			wantHdrs:   []string{"X-API-Key"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPrev := authctx.Preview(tc.kind, tc.ctxName, tc.headerName, tc.cookieName)
			if diff := cmp.Diff(tc.wantPrev, gotPrev); diff != "" {
				t.Errorf("Preview mismatch (-want +got):\n%s", diff)
			}
			gotHdrs := authctx.CredentialHeaders(tc.kind, tc.headerName)
			if diff := cmp.Diff(tc.wantHdrs, gotHdrs); diff != "" {
				t.Errorf("CredentialHeaders mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
