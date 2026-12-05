package checks

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
)

func TestPlanGuard(t *testing.T) {
	t.Run("rejects unplanned request with zero downstream calls", func(t *testing.T) {
		var calls atomic.Int32
		var rejected atomic.Int32
		plan := []PlannedRequest{{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/orders/1",
			Note:    "Read own order",
		}}
		guard, err := newPlanGuard(context.Background(), plan, senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}), func(_ context.Context, _ *http.Request, rejectErr error) {
			if errors.Is(rejectErr, ErrNotPlanned) {
				rejected.Add(1)
			}
		}, 0)
		if err != nil {
			t.Fatalf("newPlanGuard error = %v", err)
		}

		req, err := NewRequest(context.Background(), PlannedRequest{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/orders/2",
		})
		if err != nil {
			t.Fatalf("NewRequest error = %v", err)
		}
		resp, err := guard.Do(context.Background(), req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrNotPlanned) {
			t.Fatalf("Do error = %v, want ErrNotPlanned", err)
		}
		if calls.Load() != 0 {
			t.Errorf("downstream calls = %d, want 0", calls.Load())
		}
		if rejected.Load() != 1 {
			t.Errorf("OnReject calls = %d, want 1", rejected.Load())
		}
	})

	t.Run("rejects second send of single planned entry", func(t *testing.T) {
		var calls atomic.Int32
		var gotIndex int
		var gotIndexOK bool
		pr := PlannedRequest{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/orders/1",
			Note:    "Read own order",
		}
		guard, err := newPlanGuard(context.Background(), []PlannedRequest{pr}, senderFunc(func(_ context.Context, r *http.Request) (*http.Response, error) {
			calls.Add(1)
			gotIndex, gotIndexOK = PlanIndexOf(r)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}), nil, 0)
		if err != nil {
			t.Fatalf("newPlanGuard error = %v", err)
		}

		req1, err := NewRequest(context.Background(), pr)
		if err != nil {
			t.Fatalf("NewRequest 1 error = %v", err)
		}
		resp1, err := guard.Do(context.Background(), req1)
		if err != nil {
			t.Fatalf("first Do error = %v", err)
		}
		_ = resp1.Body.Close()
		if !gotIndexOK || gotIndex != 0 {
			t.Errorf("PlanIndexOf = (%d, %t), want (0, true)", gotIndex, gotIndexOK)
		}

		req2, err := NewRequest(context.Background(), pr)
		if err != nil {
			t.Fatalf("NewRequest 2 error = %v", err)
		}
		resp2, err := guard.Do(context.Background(), req2)
		if resp2 != nil {
			_ = resp2.Body.Close()
		}
		if !errors.Is(err, ErrNotPlanned) {
			t.Fatalf("second Do error = %v, want ErrNotPlanned", err)
		}
		if calls.Load() != 1 {
			t.Errorf("downstream calls = %d, want 1", calls.Load())
		}
	})

	t.Run("rejects header added after NewRequest", func(t *testing.T) {
		var calls atomic.Int32
		pr := PlannedRequest{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/orders/1",
			Headers: map[string]string{"Accept": "application/json"},
			Note:    "Read own order",
		}
		guard, err := newPlanGuard(context.Background(), []PlannedRequest{pr}, senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}), nil, 0)
		if err != nil {
			t.Fatalf("newPlanGuard error = %v", err)
		}

		req, err := NewRequest(context.Background(), pr)
		if err != nil {
			t.Fatalf("NewRequest error = %v", err)
		}
		req.Header.Set("X-Extra", "tampered")
		resp, err := guard.Do(context.Background(), req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrNotPlanned) {
			t.Fatalf("Do error = %v, want ErrNotPlanned", err)
		}
		if calls.Load() != 0 {
			t.Errorf("downstream calls = %d, want 0", calls.Load())
		}
	})

	t.Run("rejects auth context swap userA to userB", func(t *testing.T) {
		var calls atomic.Int32
		pr := PlannedRequest{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/orders/1",
			Note:    "Read own order",
		}
		guard, err := newPlanGuard(context.Background(), []PlannedRequest{pr}, senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}), nil, 0)
		if err != nil {
			t.Fatalf("newPlanGuard error = %v", err)
		}

		swapped := pr
		swapped.AuthCtx = "userB"
		req, err := NewRequest(context.Background(), swapped)
		if err != nil {
			t.Fatalf("NewRequest error = %v", err)
		}
		resp, err := guard.Do(context.Background(), req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrNotPlanned) {
			t.Fatalf("Do error = %v, want ErrNotPlanned", err)
		}
		if calls.Load() != 0 {
			t.Errorf("downstream calls = %d, want 0", calls.Load())
		}
	})

	t.Run("rejects send after verify context is cancelled without calling OnReject or downstream", func(t *testing.T) {
		var calls atomic.Int32
		var rejected atomic.Int32
		verifyCtx, cancel := context.WithCancel(context.Background())
		pr := PlannedRequest{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/orders/1",
			Note:    "Read own order",
		}
		guard, err := newPlanGuard(verifyCtx, []PlannedRequest{pr}, senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}), func(_ context.Context, _ *http.Request, _ error) {
			rejected.Add(1)
		}, 0)
		if err != nil {
			t.Fatalf("newPlanGuard error = %v", err)
		}

		cancel()
		req, err := NewRequest(context.Background(), pr)
		if err != nil {
			t.Fatalf("NewRequest error = %v", err)
		}
		resp, err := guard.Do(context.Background(), req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Do error = %v, want context.Canceled", err)
		}
		if calls.Load() != 0 {
			t.Errorf("downstream calls = %d, want 0", calls.Load())
		}
		if rejected.Load() != 0 {
			t.Errorf("OnReject calls = %d, want 0 on cancellation", rejected.Load())
		}
	})

	t.Run("allows partial out-of-order send of 2 of 5 entries and concurrent access", func(t *testing.T) {
		plan := []PlannedRequest{
			{AuthCtx: "userA", Method: "GET", URL: "https://api.example.com/orders/1", Note: "1"},
			{AuthCtx: "userA", Method: "GET", URL: "https://api.example.com/orders/2", Note: "2"},
			{AuthCtx: "userA", Method: "GET", URL: "https://api.example.com/orders/3", Note: "3"},
			{AuthCtx: "userA", Method: "GET", URL: "https://api.example.com/orders/4", Note: "4"},
			{AuthCtx: "userA", Method: "GET", URL: "https://api.example.com/orders/5", Note: "5"},
		}
		var mu sync.Mutex
		seenIndices := make([]int, 0, 2)
		guard, err := newPlanGuard(context.Background(), plan, senderFunc(func(_ context.Context, r *http.Request) (*http.Response, error) {
			idx, ok := PlanIndexOf(r)
			if !ok {
				t.Errorf("PlanIndexOf missing")
			}
			mu.Lock()
			seenIndices = append(seenIndices, idx)
			mu.Unlock()
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}), nil, 0)
		if err != nil {
			t.Fatalf("newPlanGuard error = %v", err)
		}

		// Send entries 3 and 1 concurrently out of order.
		var wg sync.WaitGroup
		for _, idx := range []int{3, 1} {
			wg.Add(1)
			go func(planIdx int) {
				defer wg.Done()
				req, reqErr := NewRequest(context.Background(), plan[planIdx])
				if reqErr != nil {
					t.Errorf("NewRequest error = %v", reqErr)
					return
				}
				resp, doErr := guard.Do(context.Background(), req)
				if doErr != nil {
					t.Errorf("Do[%d] error = %v", planIdx, doErr)
					return
				}
				_ = resp.Body.Close()
			}(idx)
		}
		wg.Wait()

		if len(seenIndices) != 2 {
			t.Fatalf("seenIndices = %v, want 2 sends", seenIndices)
		}
		if len(guard.Violations()) != 0 {
			t.Errorf("Violations = %v, want empty", guard.Violations())
		}
	})

	t.Run("allows canonical URL equivalence and duplicate entries", func(t *testing.T) {
		pr := PlannedRequest{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/orders/1",
			Note:    "Repeat",
		}
		var indices []int
		guard, err := newPlanGuard(context.Background(), []PlannedRequest{pr, pr}, senderFunc(func(_ context.Context, r *http.Request) (*http.Response, error) {
			idx, _ := PlanIndexOf(r)
			indices = append(indices, idx)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}), nil, 0)
		if err != nil {
			t.Fatalf("newPlanGuard error = %v", err)
		}
		for i := range 2 {
			alt := pr
			alt.URL = "https://API.Example.com:443/orders/1"
			req, reqErr := NewRequest(context.Background(), alt)
			if reqErr != nil {
				t.Fatalf("NewRequest[%d] error = %v", i, reqErr)
			}
			resp, doErr := guard.Do(context.Background(), req)
			if doErr != nil {
				t.Fatalf("Do[%d] error = %v", i, doErr)
			}
			_ = resp.Body.Close()
		}
		if len(indices) != 2 || indices[0] != 0 || indices[1] != 1 {
			t.Errorf("indices = %v, want [0 1]", indices)
		}
	})
}
