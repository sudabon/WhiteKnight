package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCanaryRecordsOnlyDecoyRequests(t *testing.T) {
	var canary recorder
	for _, path := range []string{"/first", "/records"} {
		response := httptest.NewRecorder()
		canary.receive(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("decoy response status = %d", response.Code)
		}
	}
	for range 2 {
		response := httptest.NewRecorder()
		canary.recordsHandler().ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/records", nil))
		var hits []record
		if err := json.Unmarshal(response.Body.Bytes(), &hits); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusOK || len(hits) != 2 ||
			hits[0] != (record{Method: "GET", Path: "/first"}) || hits[1].Path != "/records" {
			t.Fatalf("records = %+v (HTTP %d)", hits, response.Code)
		}
	}
}
