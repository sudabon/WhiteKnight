// Fixture: a net/http handler that lists rows by a path parameter without an owner check.
package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
)

type server struct{ db *sql.DB }

func routes(s *server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /invoices/{id}", s.getInvoice)
	return mux
}

func (s *server) getInvoice(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.QueryContext(r.Context(), "SELECT id, total FROM invoices WHERE id = $1", r.PathValue("id"))
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	_ = json.NewEncoder(w).Encode(rows.Next())
}
