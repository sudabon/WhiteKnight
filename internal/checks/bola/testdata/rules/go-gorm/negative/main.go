// Fixture: net/http handlers whose GORM queries carry the owner condition.
package main

import (
	"net/http"

	"gorm.io/gorm"
)

type app struct{ db *gorm.DB }

type Order struct {
	ID       int64
	UserID   int64
	TenantID int64
}

func main() {
	a := &app{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orders/{id}", a.getOrder)
	mux.HandleFunc("GET /shipments/{id}", a.getShipment)
	mux.HandleFunc("GET /returns/{id}", a.getReturn)
	_ = http.ListenAndServe(":8080", mux)
}

func uidOf(r *http.Request) int64 { return int64(len(r.Header.Get("X-User"))) }

// Query condition.
func (a *app) getOrder(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	uid := uidOf(r)
	var o Order
	if err := a.db.Where("id = ? AND user_id = ?", id, uid).First(&o).Error; err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// ORM filter with a condition struct.
func (a *app) getShipment(w http.ResponseWriter, r *http.Request) {
	var o Order
	if err := a.db.Where(&Order{UserID: uidOf(r)}).First(&o, r.PathValue("id")).Error; err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// ORM filter with a condition map.
func (a *app) getReturn(w http.ResponseWriter, r *http.Request) {
	var o Order
	if err := a.db.Where(map[string]any{"id": r.PathValue("id"), "tenant_id": uidOf(r)}).Find(&o).Error; err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}
