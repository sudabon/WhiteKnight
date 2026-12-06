package main

import "net/http"

func registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /orders/{id}", getOrder)
	mux.HandleFunc("POST /orders", createOrder)
	mux.HandleFunc("/healthz", healthz)
	mux.HandleFunc("GET /{$}", rootHandler)
}

func getOrder(w http.ResponseWriter, r *http.Request)    {}
func createOrder(w http.ResponseWriter, r *http.Request) {}
func healthz(w http.ResponseWriter, r *http.Request)     {}
func rootHandler(w http.ResponseWriter, r *http.Request) {}
