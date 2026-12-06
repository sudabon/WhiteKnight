// Fixture: a net/http handler whose query carries the owner condition.
package main

import (
	"database/sql"
	"net/http"
)

type server struct{ db *sql.DB }

func routes(s *server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /invoices/{id}", s.getInvoice)
	return mux
}

func (s *server) getInvoice(w http.ResponseWriter, r *http.Request) {
	uid := r.Header.Get("X-User")
	var total int64
	err := s.db.QueryRowContext(r.Context(),
		`SELECT total FROM invoices WHERE id = $1 AND account_id = $2`, r.PathValue("id"), uid).Scan(&total)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}
