package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/server"
)

func TestGenOperatorToken(t *testing.T) {
	var out bytes.Buffer
	if err := runGenOperatorToken([]string{"--id", "alice"}, &out); err != nil {
		t.Fatalf("runGenOperatorToken: %v", err)
	}

	output := out.String()
	lines := strings.Split(output, "\n")
	var token string
	var yamlLines []string
	inYAML := false
	for _, line := range lines {
		if strings.HasPrefix(line, "token: ") {
			token = strings.TrimSpace(strings.TrimPrefix(line, "token: "))
		}
		if strings.HasPrefix(line, "operators:") {
			inYAML = true
		}
		if inYAML {
			yamlLines = append(yamlLines, line)
		}
	}

	if len(token) < 43 {
		t.Fatalf("token length = %d, want >= 43 (output: %s)", len(token), output)
	}
	for _, ch := range token {
		isURLSafe := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
		if !isURLSafe {
			t.Fatalf("token contains non-base64url char %q", ch)
		}
	}

	ops, err := config.ParseOperators([]byte(strings.Join(yamlLines, "\n")))
	if err != nil {
		t.Fatalf("ParseOperators on generated snippet: %v", err)
	}
	if len(ops) != 1 || ops[0].ID != "alice" {
		t.Fatalf("parsed operators = %+v, want single operator alice", ops)
	}

	sum := sha256.Sum256([]byte(token))
	if hex.EncodeToString(ops[0].TokenSHA256[:]) != hex.EncodeToString(sum[:]) {
		t.Fatalf("generated hash does not match token SHA-256")
	}

	// Authenticate against a server configured with the generated YAML snippet.
	authenticator, err := auth.NewAuthenticator(ops)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	e := server.New(server.Deps{
		Logger: server.NewLogger(&bytes.Buffer{}, slog.LevelInfo),
		Auth:   authenticator,
		RegisterRoutes: []func(*echo.Group){
			func(g *echo.Group) {
				g.GET("/whoami", func(c echo.Context) error {
					id, _ := auth.OperatorID(c.Request().Context())
					return c.String(http.StatusOK, id)
				})
			},
		},
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "alice" {
		t.Fatalf("authenticated request got status=%d body=%q, want 200 alice", rec.Code, rec.Body.String())
	}

	// Reject reserved operator ID.
	if err := runGenOperatorToken([]string{"--id", "system"}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for reserved operator ID system")
	}
}
