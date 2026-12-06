package report

import (
	"bytes"
	"cmp"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/mask"
)

const (
	defaultMaxBodyBytes   = 16 << 10 // 16 KiB
	maxDecompressBytes    = 1 << 20  // 1 MiB
	minTailFragmentBytes  = 4
	omittedCompressedBody = "圧縮本文を展開できないため省略"
	omittedTooLargeBody   = "圧縮本文を展開できないため省略（展開上限 1 MiB を超過）"
)

var errDecompressLimitExceeded = errors.New("report: decompressed body exceeds 1 MiB limit")

// EvidenceMasker holds the project's current registered secrets and masker
// obtained at report generation time.
type EvidenceMasker struct {
	pm      *mask.ProjectMasker
	secrets []string
}

// NewEvidenceMasker fetches the project's current secrets from source and fails
// closed (wrapping mask.ErrSecretSource) if the secrets cannot be retrieved.
func NewEvidenceMasker(ctx context.Context, projectID uuid.UUID, source mask.SecretSource) (*EvidenceMasker, error) {
	if source == nil {
		source = mask.NoSecrets{}
	}
	secrets, err := source.Secrets(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", mask.ErrSecretSource, err)
	}
	filtered := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s != "" {
			filtered = append(filtered, s)
		}
	}
	return &EvidenceMasker{
		pm:      mask.WithSecrets(filtered),
		secrets: filtered,
	}, nil
}

// MaskString replaces registered secrets in a free-text string.
func (m *EvidenceMasker) MaskString(s string) string {
	if m == nil || m.pm == nil {
		return s
	}
	return m.pm.String(s)
}

// MaskURL masks sensitive query parameters, userinfo passwords, and registered secrets in rawURL.
func (m *EvidenceMasker) MaskURL(rawURL string) string {
	if m == nil || m.pm == nil {
		return rawURL
	}
	return m.pm.URL(rawURL)
}

// MaskHeaders masks sensitive header names and registered secrets, returning
// headers sorted deterministically by header name.
func (m *EvidenceMasker) MaskHeaders(h http.Header) []Header {
	if len(h) == 0 {
		return []Header{}
	}
	var masked http.Header
	if m != nil && m.pm != nil {
		masked = m.pm.Header(h)
	} else {
		masked = h
	}
	names := make([]string, 0, len(masked))
	for k := range masked {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make([]Header, 0, len(names))
	for _, k := range names {
		for _, v := range masked[k] {
			out = append(out, Header{Name: k, Value: v})
		}
	}
	return out
}

// ProcessEvidence processes all exchanges of a finding into a report Evidence block.
// If the finding's evidence could not be decrypted, it returns Available=false with
// the error code so report generation continues for other findings.
func ProcessEvidence(in FindingInput, masker *EvidenceMasker, maxBodyBytes int) Evidence {
	if maxBodyBytes <= 0 {
		maxBodyBytes = defaultMaxBodyBytes
	}
	if !in.EvidenceAvailable {
		errCode := in.EvidenceError
		if errCode == "" {
			errCode = EvidenceErrorDecryptionFailed
		}
		return Evidence{
			Available: false,
			Error:     &errCode,
			Exchanges: []Exchange{},
		}
	}

	sorted := slices.Clone(in.Exchanges)
	slices.SortStableFunc(sorted, func(a, b ExchangeInput) int {
		return cmp.Compare(a.Seq, b.Seq)
	})

	exchanges := make([]Exchange, 0, len(sorted))
	for _, ex := range sorted {
		if ex.DetailError != "" {
			errCode := ex.DetailError
			return Evidence{
				Available: false,
				Error:     &errCode,
				Exchanges: []Exchange{},
			}
		}
		out := Exchange{
			Seq:          ex.Seq,
			AuthContext:  ex.AuthContext,
			PlanIndex:    cloneIntPtr(ex.PlanIndex),
			AuditEventID: cloneStringPtr(ex.AuditEventID),
			StartedAt:    ex.StartedAt,
			DurationMS:   ex.DurationMS,
			Error:        cloneStringPtr(ex.ErrorKind),
		}
		if ex.Request != nil {
			out.Request = &HTTPRequest{
				Method:  ex.Request.Method,
				URL:     masker.MaskURL(ex.Request.URL),
				Headers: masker.MaskHeaders(ex.Request.Headers),
				Body:    processBody(ex.Request.Headers, ex.Request.Body, ex.Request.BodyTruncated, masker, maxBodyBytes),
			}
		}
		if ex.Response != nil {
			out.Response = &HTTPResponse{
				Status:  ex.Response.Status,
				Headers: masker.MaskHeaders(ex.Response.Headers),
				Body:    processBody(ex.Response.Headers, ex.Response.Body, ex.Response.BodyTruncated, masker, maxBodyBytes),
			}
		}
		exchanges = append(exchanges, out)
	}

	return Evidence{
		Available: true,
		Error:     nil,
		Exchanges: exchanges,
	}
}

func processBody(headers http.Header, raw []byte, alreadyTruncated bool, masker *EvidenceMasker, maxBodyBytes int) *Body {
	if len(raw) == 0 && !alreadyTruncated {
		return nil
	}

	data := raw
	encoding := contentEncodingOf(headers)
	if encoding != "" {
		decompressed, err := decompressBody(encoding, raw, maxDecompressBytes)
		if err != nil {
			reason := omittedCompressedBody
			if errors.Is(err, errDecompressLimitExceeded) {
				reason = omittedTooLargeBody
			}
			return &Body{
				Encoding:      BodyEncodingUTF8,
				Content:       "",
				Truncated:     true,
				OmittedReason: &reason,
			}
		}
		data = decompressed
	}

	// Step 2: Re-mask before truncation so secrets straddling the cut boundary are never exposed.
	masked := bytes.Clone(data)
	if masker != nil && masker.pm != nil {
		masked = masker.pm.Bytes(masked)
	}

	// Step 3: Mask truncated tail fragments matching >=4-byte prefixes of registered secrets.
	if alreadyTruncated && masker != nil && len(masker.secrets) > 0 {
		masked = maskTailSecretFragment(masked, masker.secrets)
	}

	// Step 4 & 5: Truncate (at UTF-8 rune boundary for valid text) and encode.
	isText := utf8.Valid(masked) && !bytes.ContainsRune(masked, 0)
	truncated := alreadyTruncated
	if len(masked) > maxBodyBytes {
		truncated = true
		if isText {
			masked = truncateUTF8(masked, maxBodyBytes)
		} else {
			masked = masked[:maxBodyBytes]
		}
	}

	if isText {
		return &Body{
			Encoding:      BodyEncodingUTF8,
			Content:       string(masked),
			Truncated:     truncated,
			OmittedReason: nil,
		}
	}
	return &Body{
		Encoding:      BodyEncodingBase64,
		Content:       base64.StdEncoding.EncodeToString(masked),
		Truncated:     truncated,
		OmittedReason: nil,
	}
}

func contentEncodingOf(headers http.Header) string {
	if headers == nil {
		return ""
	}
	val := strings.TrimSpace(strings.ToLower(headers.Get("Content-Encoding")))
	if val == "" || val == "identity" {
		return ""
	}
	return val
}

func decompressBody(encoding string, raw []byte, limit int64) ([]byte, error) {
	switch encoding {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("gzip open: %w", err)
		}
		defer func() { _ = zr.Close() }()
		return readWithLimit(zr, limit)
	case "deflate":
		// RFC 7230 deflate is zlib-wrapped (RFC 1950), though some servers emit raw deflate (RFC 1951).
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err == nil {
			defer func() { _ = zr.Close() }()
			out, readErr := readWithLimit(zr, limit)
			if readErr == nil || errors.Is(readErr, errDecompressLimitExceeded) {
				return out, readErr
			}
		}
		fr := flate.NewReader(bytes.NewReader(raw))
		defer func() { _ = fr.Close() }()
		return readWithLimit(fr, limit)
	default:
		return nil, fmt.Errorf("unsupported content-encoding %q", encoding)
	}
}

func readWithLimit(r io.Reader, limit int64) ([]byte, error) {
	lr := io.LimitReader(r, limit+1)
	out, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, errDecompressLimitExceeded
	}
	return out, nil
}

// maskTailSecretFragment replaces any suffix of data that matches a prefix of at
// least minTailFragmentBytes of any registered secret with mask.Replacement.
func maskTailSecretFragment(data []byte, secrets []string) []byte {
	bestLen := 0
	for _, sec := range secrets {
		if len(sec) < minTailFragmentBytes {
			continue
		}
		maxCheck := min(len(sec), len(data))
		for k := maxCheck; k >= minTailFragmentBytes; k-- {
			if k <= bestLen {
				break
			}
			if bytes.HasSuffix(data, []byte(sec[:k])) {
				bestLen = k
				break
			}
		}
	}
	if bestLen == 0 {
		return data
	}
	out := make([]byte, 0, len(data)-bestLen+len(mask.Replacement))
	out = append(out, data[:len(data)-bestLen]...)
	out = append(out, mask.Replacement...)
	return out
}

// truncateUTF8 slices valid UTF-8 b to at most maxBytes without splitting a rune.
func truncateUTF8(b []byte, maxBytes int) []byte {
	if len(b) <= maxBytes {
		return b
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return b[:cut]
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
