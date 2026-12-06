package checks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestRecorder(t *testing.T) {
	t.Run("truncates 3 MiB response to 1 MiB for both record and Check and sets BodyTruncated", func(t *testing.T) {
		big := bytes.Repeat([]byte("A"), 3*1024*1024)
		big[0] = 'S'
		big[1024*1024-1] = 'E'
		big[1024*1024] = 'X'

		rec := newExchangeRecorder(senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/octet-stream"}},
				Body:       io.NopCloser(bytes.NewReader(big)),
			}, nil
		}), Limits{})

		req, err := NewRequest(context.Background(), PlannedRequest{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/big",
		})
		if err != nil {
			t.Fatalf("NewRequest error = %v", err)
		}

		resp, err := rec.Do(context.Background(), req)
		if err != nil {
			t.Fatalf("Do error = %v", err)
		}
		if !BodyTruncated(resp) {
			t.Error("BodyTruncated(resp) = false, want true")
		}
		gotByCheck, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("ReadAll error = %v", err)
		}
		if !BodyTruncated(resp) {
			t.Error("BodyTruncated(resp) after Close = false, want true")
		}

		want := big[:1024*1024]
		if !bytes.Equal(gotByCheck, want) {
			t.Fatalf("Check body len = %d, want %d with matching prefix", len(gotByCheck), len(want))
		}
		exchanges := rec.Exchanges()
		if len(exchanges) != 1 {
			t.Fatalf("len(exchanges) = %d, want 1", len(exchanges))
		}
		if !exchanges[0].ResponseTruncated {
			t.Error("ResponseTruncated = false, want true")
		}
		if !bytes.Equal(exchanges[0].ResponseBody, want) {
			t.Errorf("recorded body does not match Check body")
		}
	})

	t.Run("BodyTruncated is false when response is within limit or nil", func(t *testing.T) {
		small := bytes.Repeat([]byte("B"), 1024*1024)
		rec := newExchangeRecorder(senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(small)),
			}, nil
		}), Limits{})

		req, err := NewRequest(context.Background(), PlannedRequest{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/exact",
		})
		if err != nil {
			t.Fatalf("NewRequest error = %v", err)
		}
		resp, err := rec.Do(context.Background(), req)
		if err != nil {
			t.Fatalf("Do error = %v", err)
		}
		_ = resp.Body.Close()

		if BodyTruncated(resp) {
			t.Error("BodyTruncated(resp) = true at exact limit, want false")
		}
		if BodyTruncated(nil) {
			t.Error("BodyTruncated(nil) = true, want false")
		}
		if BodyTruncated(&http.Response{Body: http.NoBody}) {
			t.Error("BodyTruncated(unrecorded) = true, want false")
		}
		if rec.Exchanges()[0].ResponseTruncated {
			t.Error("ResponseTruncated = true at exact limit, want false")
		}
	})

	t.Run("downstream Authorization header is not recorded", func(t *testing.T) {
		rec := newExchangeRecorder(senderFunc(func(_ context.Context, r *http.Request) (*http.Response, error) {
			r.Header.Set("Authorization", "Bearer super-secret-token")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader([]byte("ok"))),
			}, nil
		}), Limits{})

		req, err := NewRequest(context.Background(), PlannedRequest{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/profile",
			Headers: map[string]string{"Accept": "application/json"},
		})
		if err != nil {
			t.Fatalf("NewRequest error = %v", err)
		}
		resp, err := rec.Do(context.Background(), req)
		if err != nil {
			t.Fatalf("Do error = %v", err)
		}
		_ = resp.Body.Close()

		exchanges := rec.Exchanges()
		if len(exchanges) != 1 {
			t.Fatalf("len(exchanges) = %d, want 1", len(exchanges))
		}
		if got := exchanges[0].RequestHeaders.Get("Authorization"); got != "" {
			t.Errorf("recorded Authorization header = %q, want empty", got)
		}
		if got := req.Header.Get("Authorization"); got != "" {
			t.Errorf("caller req Authorization header mutated to %q", got)
		}
		if exchanges[0].AuthCtx != "userA" {
			t.Errorf("AuthCtx = %q, want userA", exchanges[0].AuthCtx)
		}
	})

	t.Run("records downstream errors and elapsed duration", func(t *testing.T) {
		sentinel := errors.New("out of scope")
		rec := newExchangeRecorder(senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			time.Sleep(5 * time.Millisecond)
			return nil, sentinel
		}), Limits{})

		req, err := NewRequest(context.Background(), PlannedRequest{
			AuthCtx: "anonymous",
			Method:  "GET",
			URL:     "https://api.example.com/blocked",
		})
		if err != nil {
			t.Fatalf("NewRequest error = %v", err)
		}
		resp, err := rec.Do(context.Background(), req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, sentinel) {
			t.Fatalf("Do error = %v, want %v", err, sentinel)
		}

		exchanges := rec.Exchanges()
		if len(exchanges) != 1 {
			t.Fatalf("len(exchanges) = %d, want 1", len(exchanges))
		}
		if !errors.Is(exchanges[0].Err, sentinel) || exchanges[0].Error != sentinel.Error() {
			t.Errorf("recorded error = (%q, %v), want %v", exchanges[0].Error, exchanges[0].Err, sentinel)
		}
		if exchanges[0].Duration < 5*time.Millisecond {
			t.Errorf("Duration = %v, want >= 5ms", exchanges[0].Duration)
		}
	})

	t.Run("concurrent sends get unique sequential numbers without race", func(t *testing.T) {
		const n = 20
		rec := newExchangeRecorder(senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader([]byte("ok"))),
			}, nil
		}), Limits{})

		var wg sync.WaitGroup
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req, err := NewRequest(context.Background(), PlannedRequest{
					AuthCtx: "anonymous",
					Method:  "GET",
					URL:     "https://api.example.com/ping",
				})
				if err != nil {
					t.Errorf("NewRequest error = %v", err)
					return
				}
				resp, err := rec.Do(context.Background(), req)
				if err != nil {
					t.Errorf("Do error = %v", err)
					return
				}
				_ = resp.Body.Close()
			}()
		}
		wg.Wait()

		exchanges := rec.Exchanges()
		if len(exchanges) != n {
			t.Fatalf("len(exchanges) = %d, want %d", len(exchanges), n)
		}
		seen := make(map[int]bool, n)
		for i, ex := range exchanges {
			if ex.Sequence != i+1 {
				t.Errorf("exchanges[%d].Sequence = %d, want %d", i, ex.Sequence, i+1)
			}
			if seen[ex.Sequence] {
				t.Errorf("duplicate sequence %d", ex.Sequence)
			}
			seen[ex.Sequence] = true
		}
	})
}
