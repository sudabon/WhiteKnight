package report

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/mask"
)

type staticSecretSource struct {
	secrets []string
	err     error
}

func (s staticSecretSource) Secrets(context.Context, uuid.UUID) ([]string, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.secrets, nil
}

func TestEvidenceDecompress(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	projectID := uuid.New()
	masker, err := NewEvidenceMasker(ctx, projectID, staticSecretSource{
		secrets: []string{"tok-userA-001"},
	})
	if err != nil {
		t.Fatalf("NewEvidenceMasker() error = %v", err)
	}

	t.Run("gzip_decompressed_and_masked", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write([]byte(`{"token":"tok-userA-001","ok":true}`)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}

		ev := ProcessEvidence(FindingInput{
			EvidenceAvailable: true,
			Exchanges: []ExchangeInput{
				{
					Seq: 1,
					Response: &RawHTTPResponse{
						Status:  200,
						Headers: http.Header{"Content-Encoding": {"gzip"}},
						Body:    buf.Bytes(),
					},
				},
			},
		}, masker, defaultMaxBodyBytes)

		body := ev.Exchanges[0].Response.Body
		if body == nil {
			t.Fatal("body is nil")
		}
		if body.OmittedReason != nil {
			t.Fatalf("unexpected omitted_reason: %q", *body.OmittedReason)
		}
		if strings.Contains(body.Content, "tok-userA-001") {
			t.Errorf("secret leaked in decompressed body: %q", body.Content)
		}
		if body.Content != `{"token":"****","ok":true}` {
			t.Errorf("body.Content = %q, want masked JSON", body.Content)
		}
	})

	t.Run("deflate_decompressed_and_masked", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		zw := zlib.NewWriter(&buf)
		if _, err := zw.Write([]byte("secret=tok-userA-001")); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}

		ev := ProcessEvidence(FindingInput{
			EvidenceAvailable: true,
			Exchanges: []ExchangeInput{
				{
					Seq: 1,
					Response: &RawHTTPResponse{
						Status:  200,
						Headers: http.Header{"Content-Encoding": {"deflate"}},
						Body:    buf.Bytes(),
					},
				},
			},
		}, masker, defaultMaxBodyBytes)

		body := ev.Exchanges[0].Response.Body
		if body == nil || body.Content != "secret=****" {
			t.Fatalf("body = %+v, want secret=****", body)
		}
	})

	t.Run("corrupt_gzip_omitted", func(t *testing.T) {
		t.Parallel()
		ev := ProcessEvidence(FindingInput{
			EvidenceAvailable: true,
			Exchanges: []ExchangeInput{
				{
					Seq: 1,
					Response: &RawHTTPResponse{
						Status:  200,
						Headers: http.Header{"Content-Encoding": {"gzip"}},
						Body:    []byte("not-valid-gzip-data-with-tok-userA-001"),
					},
				},
			},
		}, masker, defaultMaxBodyBytes)

		body := ev.Exchanges[0].Response.Body
		if body == nil {
			t.Fatal("body is nil")
		}
		if body.Content != "" {
			t.Errorf("corrupt gzip body content = %q, want empty", body.Content)
		}
		if body.OmittedReason == nil || !strings.Contains(*body.OmittedReason, omittedCompressedBody) {
			t.Errorf("omitted_reason = %v, want to contain %q", body.OmittedReason, omittedCompressedBody)
		}
		if !body.Truncated {
			t.Errorf("truncated = false, want true")
		}
	})

	t.Run("gzip_exceeding_1MiB_omitted", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		payload := bytes.Repeat([]byte("A"), 2<<20) // 2 MiB
		if _, err := zw.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}

		ev := ProcessEvidence(FindingInput{
			EvidenceAvailable: true,
			Exchanges: []ExchangeInput{
				{
					Seq: 1,
					Response: &RawHTTPResponse{
						Status:  200,
						Headers: http.Header{"Content-Encoding": {"gzip"}},
						Body:    buf.Bytes(),
					},
				},
			},
		}, masker, defaultMaxBodyBytes)

		body := ev.Exchanges[0].Response.Body
		if body == nil {
			t.Fatal("body is nil")
		}
		if body.Content != "" {
			t.Errorf("oversized gzip body content len = %d, want 0", len(body.Content))
		}
		if body.OmittedReason == nil || !strings.Contains(*body.OmittedReason, omittedCompressedBody) {
			t.Errorf("omitted_reason = %v, want omission reason", body.OmittedReason)
		}
	})
}

func TestEvidenceMaskThenTruncate(t *testing.T) {
	t.Parallel()

	masker, err := NewEvidenceMasker(t.Context(), uuid.New(), staticSecretSource{
		secrets: []string{"tok-userA-001"},
	})
	if err != nil {
		t.Fatalf("NewEvidenceMasker() error = %v", err)
	}

	// Build a 100 KiB UTF-8 body with multi-byte Japanese runes right at the 16 KiB boundary
	// and a secret inside the retained portion as well as straddling the 16 KiB boundary.
	prefix := "start tok-userA-001 "
	// Fill up to 16382 bytes so a 3-byte Japanese rune ("あ") straddles 16384.
	padLen := defaultMaxBodyBytes - 2 - len(prefix)
	bodyBytes := []byte(prefix + strings.Repeat("x", padLen) + "あ" + "tok-userA-001" + strings.Repeat("z", 100<<10))

	ev := ProcessEvidence(FindingInput{
		EvidenceAvailable: true,
		Exchanges: []ExchangeInput{
			{
				Seq: 1,
				Request: &RawHTTPRequest{
					Method: "GET",
					URL:    "https://api.example.com/orders/1?q=tok-userA-001",
				},
				Response: &RawHTTPResponse{
					Status: 200,
					Body:   bodyBytes,
				},
			},
		},
	}, masker, defaultMaxBodyBytes)

	req := ev.Exchanges[0].Request
	if strings.Contains(req.URL, "tok-userA-001") || !strings.Contains(req.URL, "q=****") {
		t.Errorf("request URL = %q, want secret masked", req.URL)
	}
	respBody := ev.Exchanges[0].Response.Body
	if respBody == nil {
		t.Fatal("response body is nil")
	}
	if !respBody.Truncated {
		t.Errorf("truncated = false, want true")
	}
	if len(respBody.Content) > defaultMaxBodyBytes {
		t.Errorf("len(body) = %d, exceeds %d", len(respBody.Content), defaultMaxBodyBytes)
	}
	if !utf8.ValidString(respBody.Content) {
		t.Errorf("truncated body is not valid UTF-8")
	}
	if strings.Contains(respBody.Content, "tok-userA-001") {
		t.Errorf("secret leaked in response body")
	}
	if !strings.HasPrefix(respBody.Content, "start **** ") {
		t.Errorf("body prefix = %q, want masked secret", respBody.Content[:20])
	}

	reasoning := masker.MaskString("response leaked tok-userA-001")
	if reasoning != "response leaked ****" {
		t.Errorf("masked reasoning = %q", reasoning)
	}
}

func TestEvidenceSecretSourceError(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("kms down")
	_, err := NewEvidenceMasker(t.Context(), uuid.New(), staticSecretSource{err: wantErr})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, mask.ErrSecretSource) {
		t.Errorf("error = %v, want wrapped mask.ErrSecretSource", err)
	}
}

func TestEvidenceTailFragment(t *testing.T) {
	t.Parallel()

	masker, err := NewEvidenceMasker(t.Context(), uuid.New(), staticSecretSource{
		secrets: []string{"tok-userA-001"},
	})
	if err != nil {
		t.Fatalf("NewEvidenceMasker() error = %v", err)
	}

	ev := ProcessEvidence(FindingInput{
		EvidenceAvailable: true,
		Exchanges: []ExchangeInput{
			{
				Seq: 1,
				Response: &RawHTTPResponse{
					Status:        200,
					Body:          []byte(`{"prefix":"ok","leak":"tok-u`),
					BodyTruncated: true,
				},
			},
		},
	}, masker, defaultMaxBodyBytes)

	body := ev.Exchanges[0].Response.Body
	if body == nil {
		t.Fatal("body is nil")
	}
	if strings.Contains(body.Content, "tok-u") {
		t.Errorf("tail fragment leaked: %q", body.Content)
	}
	if body.Content != `{"prefix":"ok","leak":"****` {
		t.Errorf("body.Content = %q", body.Content)
	}
	if !body.Truncated {
		t.Errorf("truncated = false, want true")
	}
}

func TestEvidenceEncoding(t *testing.T) {
	t.Parallel()

	masker, err := NewEvidenceMasker(t.Context(), uuid.New(), mask.NoSecrets{})
	if err != nil {
		t.Fatalf("NewEvidenceMasker() error = %v", err)
	}

	raw := []byte{'A', 'B', 0x00, 'C', 'D'}
	ev := ProcessEvidence(FindingInput{
		EvidenceAvailable: true,
		Exchanges: []ExchangeInput{
			{
				Seq: 1,
				Response: &RawHTTPResponse{
					Status: 200,
					Body:   raw,
				},
			},
		},
	}, masker, defaultMaxBodyBytes)

	body := ev.Exchanges[0].Response.Body
	if body == nil {
		t.Fatal("body is nil")
	}
	if body.Encoding != BodyEncodingBase64 {
		t.Errorf("encoding = %q, want %q", body.Encoding, BodyEncodingBase64)
	}
	decoded, err := base64.StdEncoding.DecodeString(body.Content)
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Errorf("decoded = %x, want %x", decoded, raw)
	}
}

func TestEvidenceUnavailable(t *testing.T) {
	t.Parallel()

	masker, err := NewEvidenceMasker(t.Context(), uuid.New(), mask.NoSecrets{})
	if err != nil {
		t.Fatalf("NewEvidenceMasker() error = %v", err)
	}

	bad := ProcessEvidence(FindingInput{
		CandidateID:       "cand-bad",
		EvidenceAvailable: false,
		EvidenceError:     EvidenceErrorDecryptionFailed,
	}, masker, defaultMaxBodyBytes)
	if bad.Available {
		t.Errorf("bad.Available = true, want false")
	}
	if bad.Error == nil || *bad.Error != EvidenceErrorDecryptionFailed {
		t.Errorf("bad.Error = %v, want %q", bad.Error, EvidenceErrorDecryptionFailed)
	}
	if len(bad.Exchanges) != 0 {
		t.Errorf("bad.Exchanges len = %d, want 0", len(bad.Exchanges))
	}

	good := ProcessEvidence(FindingInput{
		CandidateID:       "cand-good",
		EvidenceAvailable: true,
		Exchanges: []ExchangeInput{
			{
				Seq:      1,
				Request:  &RawHTTPRequest{Method: "GET", URL: "https://api.example.com/ok"},
				Response: &RawHTTPResponse{Status: 200, Body: []byte("ok")},
			},
		},
	}, masker, defaultMaxBodyBytes)
	if !good.Available || good.Error != nil || len(good.Exchanges) != 1 {
		t.Errorf("good evidence = %+v, want available with 1 exchange", good)
	}
}
