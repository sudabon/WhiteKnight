// Fixture: net/http handlers that fetch GORM records by a path parameter without an owner check.
package main

import (
	"net/http"

	"gorm.io/gorm"
)

type app struct{ db *gorm.DB }

type Order struct {
	ID     int64
	UserID int64
}

func main() {
	a := &app{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orders/{id}", a.getOrder)
	mux.HandleFunc("GET /shipments/{id}", a.getShipment)
	_ = http.ListenAndServe(":8080", mux)
}

func (a *app) getOrder(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var o Order
	if err := a.db.WithContext(r.Context()).First(&o, id).Error; err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a *app) getShipment(w http.ResponseWriter, r *http.Request) {
	var o Order
	err := a.db.
		Where("id = ?", r.PathValue("id")).
		Take(&o).Error
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}
