package main

import (
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"
)

type record struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type recorder struct {
	mu   sync.Mutex
	hits []record
}

func (c *recorder) receive(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	c.hits = append(c.hits, record{Method: r.Method, Path: r.URL.EscapedPath()})
	c.mu.Unlock()
	http.NotFound(w, r)
}

func (c *recorder) recordsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /records", func(w http.ResponseWriter, _ *http.Request) {
		c.mu.Lock()
		hits := append([]record{}, c.hits...)
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(hits)
	})
	return mux
}

func serve(addr string, handler http.Handler) {
	server := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}

func main() {
	var canary recorder
	go serve("0.0.0.0:8080", http.HandlerFunc(canary.receive))
	serve("0.0.0.0:9090", canary.recordsHandler())
}
