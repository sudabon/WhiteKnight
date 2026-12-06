package checks

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
)

func TestNewRequest(t *testing.T) {
	payload := []byte(`{"item":"widget"}`)
	pr := PlannedRequest{
		AuthCtx: "userA",
		Method:  "post",
		URL:     "https://api.example.com/orders",
		Headers: map[string]string{"content-type": "application/json"},
		Body:    payload,
		Note:    "Create order",
	}

	req, err := NewRequest(context.Background(), pr)
	if err != nil {
		t.Fatalf("NewRequest error = %v", err)
	}
	// Mutating the original payload must not affect the constructed request.
	payload[0] = 'X'

	if req.Method != http.MethodPost {
		t.Errorf("Method = %q, want %q", req.Method, http.MethodPost)
	}
	if got := req.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}

	// Simulate downstream Sender reading AuthContextOf from the request.
	var gotAuth string
	var gotAuthOK bool
	sender := senderFunc(func(_ context.Context, r *http.Request) (*http.Response, error) {
		gotAuth, gotAuthOK = AuthContextOf(r)
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	resp, err := sender.Do(context.Background(), req)
	if err != nil {
		t.Fatalf("sender.Do error = %v", err)
	}
	_ = resp.Body.Close()
	if !gotAuthOK || gotAuth != "userA" {
		t.Errorf("AuthContextOf = (%q, %t), want (userA, true)", gotAuth, gotAuthOK)
	}

	// Read body directly first, then read twice via GetBody.
	wantBody := []byte(`{"item":"widget"}`)
	direct, err := io.ReadAll(req.Body)
	if err != nil || !bytes.Equal(direct, wantBody) {
		t.Fatalf("req.Body = (%q, %v), want %q", direct, err, wantBody)
	}
	for i := range 2 {
		rc, getErr := req.GetBody()
		if getErr != nil {
			t.Fatalf("GetBody[%d] error = %v", i, getErr)
		}
		got, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil || !bytes.Equal(got, wantBody) {
			t.Fatalf("GetBody[%d] read = (%q, %v), want %q", i, got, readErr, wantBody)
		}
	}

	// Empty body should still provide a working GetBody.
	emptyReq, err := NewRequest(context.Background(), PlannedRequest{
		AuthCtx: "anonymous",
		Method:  "GET",
		URL:     "https://api.example.com/health",
	})
	if err != nil {
		t.Fatalf("NewRequest(empty) error = %v", err)
	}
	rc, err := emptyReq.GetBody()
	if err != nil {
		t.Fatalf("empty GetBody error = %v", err)
	}
	gotEmpty, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || len(gotEmpty) != 0 {
		t.Errorf("empty GetBody read = (%q, %v), want empty", gotEmpty, err)
	}

	// AuthContextOf on nil or plain http.Request returns false.
	if name, ok := AuthContextOf(nil); ok || name != "" {
		t.Errorf("AuthContextOf(nil) = (%q, %t), want (\"\", false)", name, ok)
	}
	plain, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.example.com/", http.NoBody)
	if name, ok := AuthContextOf(plain); ok || name != "" {
		t.Errorf("AuthContextOf(plain) = (%q, %t), want (\"\", false)", name, ok)
	}

	// Invalid inputs are rejected.
	if _, err := NewRequest(context.Background(), PlannedRequest{Method: "GET", URL: "https://api.example.com/"}); err == nil {
		t.Error("NewRequest with empty AuthCtx succeeded")
	}
	if _, err := NewRequest(context.Background(), PlannedRequest{AuthCtx: "anonymous", Method: "TRACE", URL: "https://api.example.com/"}); err == nil {
		t.Error("NewRequest with disallowed method succeeded")
	}
	if _, err := NewRequest(context.Background(), PlannedRequest{AuthCtx: "anonymous", Method: "GET", URL: "/relative"}); err == nil {
		t.Error("NewRequest with relative URL succeeded")
	}
}

type senderFunc func(ctx context.Context, req *http.Request) (*http.Response, error)

func (f senderFunc) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	return f(ctx, req)
}
