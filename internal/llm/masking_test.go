package llm_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/mask"
)

const registeredSecret = "tok-userB-0123456789"

func TestMask_HeadersJSONBearerAndSecrets(t *testing.T) {
	h := newHarness(t, nil)
	h.masker.secrets = []string{registeredSecret}
	h.masker.names = []string{"X-Wk-Session"} // only the audit masker knows this header

	req := h.request(llm.StageVerifying,
		"GET /orders HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer abc123def\r\nCookie: session=xyz789\r\n"+
			"X-Wk-Session: sess-777\r\nX-Other-Session: keep-me\r\n  proxy-authorization:Basic dXNlcjpwYXNz\r\n\r\n",
		`{"headers": {"X-Api-Key": "k-1", "Content-Type": "application/json", "X-Access\u002dToken": "at-42"}}`,
		`HTTP/1.1 200 OK`+"\n\n"+`{"id":"`+registeredSecret+`","owner":"userB"}`,
		"retry with bearer zzz999.yyy/Q== and note the value",
	)
	if _, err := h.gateway.Complete(context.Background(), req); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	sent := strings.Join(sentContents(t, h.fake, 0), "\n---\n")
	raw := string(h.fake.Requests()[0].Body)

	for _, want := range []string{
		"Authorization: ****",
		"Cookie: ****",
		"X-Wk-Session: ****",
		"  proxy-authorization: ****",
		`"X-Api-Key": "****"`,
		`"X-Access\u002dToken": "****"`, // escaped names are matched decoded and kept as written
		`{"id":"****","owner":"userB"}`,
		"retry with bearer **** and note",
		// Non-sensitive data is kept.
		"Host: api.example.com",
		"X-Other-Session: keep-me",
		`"Content-Type": "application/json"`,
	} {
		if !strings.Contains(sent, want) {
			t.Errorf("sent prompt lacks %q:\n%s", want, sent)
		}
	}
	for _, secret := range []string{"abc123def", "xyz789", "sess-777", "dXNlcjpwYXNz", `"k-1"`, "at-42", registeredSecret, "zzz999"} {
		if strings.Contains(raw, secret) {
			t.Errorf("sent body contains %q:\n%s", secret, raw)
		}
	}
}

func TestMask_AuditMasker(t *testing.T) {
	source := &secretSourceStub{secrets: []string{registeredSecret}}
	h := newHarness(t, nil)
	gw, err := llm.New(enabledConfig(t, h.fake.BaseURL()), llm.Deps{
		Projects: fakeProjects{h.projectID: true},
		Masker:   llm.NewAuditMasker(mask.New(source)),
		Usage:    h.usage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = gw.Complete(context.Background(), h.request(llm.StageReporting, "token="+registeredSecret+"\nSet-Cookie: a=b")); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	sent := sentContents(t, h.fake, 0)[0]
	if sent != "token=****\nSet-Cookie: ****" {
		t.Errorf("sent = %q", sent)
	}

	source.err = errors.New("secret store unavailable")
	_, err = gw.Complete(context.Background(), h.request(llm.StageReporting, "hello"))
	wantKind(t, err, llm.ErrMaskingFailed)
	if n := h.fake.RequestCount(); n != 1 {
		t.Errorf("fake received %d requests, want only the first", n)
	}
}

type secretSourceStub struct {
	secrets []string
	err     error
}

func (s *secretSourceStub) Secrets(context.Context, uuid.UUID) ([]string, error) {
	return s.secrets, s.err
}

func TestMask_FailClosed(t *testing.T) {
	h := newHarness(t, nil)
	h.masker.err = errors.New("secrets unavailable")
	resp, err := h.gateway.Complete(context.Background(), h.request(llm.StageInvestigating, "Authorization: Bearer abc"))
	wantKind(t, err, llm.ErrMaskingFailed)
	if resp.Content != "" {
		t.Errorf("content = %q", resp.Content)
	}
	if n := h.fake.RequestCount(); n != 0 {
		t.Errorf("fake received %d requests, want 0", n)
	}
	if n := len(h.usage.all()); n != 0 {
		t.Errorf("usage records = %d, want 0", n)
	}
	if strings.Contains(h.logs.String(), "abc") {
		t.Errorf("log contains prompt text: %s", h.logs.String())
	}
}

func TestMask_PromptSizeAfterMasking(t *testing.T) {
	h := newHarness(t, func(c *llm.Config) { c.MaxPromptBytes = 50 })
	long := strings.Repeat("x", 40)
	h.masker.secrets = []string{long}

	cases := []struct {
		name     string
		contents []string
		wantErr  error
	}{
		{"exactly the limit", []string{strings.Repeat("a", 25), strings.Repeat("b", 25)}, nil},
		{"one byte over", []string{strings.Repeat("a", 25), strings.Repeat("b", 26)}, llm.ErrInvalidRequest},
		{"multi-byte runes count as UTF-8 bytes", []string{strings.Repeat("あ", 17)}, llm.ErrInvalidRequest},
		{"over before masking but within after", []string{long + strings.Repeat("c", 20)}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := h.fake.RequestCount()
			_, err := h.gateway.Complete(context.Background(), h.request(llm.StageInvestigating, tc.contents...))
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Complete: %v", err)
				}
				if h.fake.RequestCount() != before+1 {
					t.Fatal("request not sent")
				}
				return
			}
			wantKind(t, err, tc.wantErr)
			if h.fake.RequestCount() != before {
				t.Fatal("oversized request was sent")
			}
		})
	}
}
