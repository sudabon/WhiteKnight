// Command ordersapi serves customer orders and a product search.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type User struct {
	ID       int64
	Name     string
	Role     string
	APIToken string
}

type Order struct {
	ID         int64
	UserID     int64
	User       User
	Item       string
	Quantity   int64
	TotalCents int64
}

type Product struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Category   string `json:"category"`
	PriceCents int64  `json:"price_cents"`
}

type orderResponse struct {
	ID         int64  `json:"id"`
	Owner      string `json:"owner"`
	Item       string `json:"item"`
	Quantity   int64  `json:"quantity"`
	TotalCents int64  `json:"total_cents"`
}

type errorResponse struct {
	Error string `json:"error"`
}

var orderIDPattern = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

type app struct {
	db     *gorm.DB
	tokens map[string]User
}

func main() {
	db, err := gorm.Open(postgres.Open(os.Getenv("DATABASE_URL")), &gorm.Config{})
	if err != nil {
		log.Fatal(err)
	}
	var users []User
	if err := db.Find(&users).Error; err != nil {
		log.Fatal(err)
	}
	a := &app{db: db, tokens: make(map[string]User)}
	for _, u := range users {
		a.tokens[u.APIToken] = u
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.healthz)
	mux.HandleFunc("GET /orders/{id}", a.getOrder)
	mux.HandleFunc("GET /products/search", a.searchProducts)

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write response: %v", err)
	}
}

func (a *app) authenticate(r *http.Request) (User, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	u, known := a.tokens[token]
	return u, ok && known
}

func (a *app) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	sqlDB, err := a.db.DB()
	if err == nil {
		err = sqlDB.PingContext(ctx)
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, errorResponse{"unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *app) getOrder(w http.ResponseWriter, r *http.Request) {
	_, ok := a.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, errorResponse{"unauthorized"})
		return
	}
	raw := r.PathValue("id")
	if !orderIDPattern.MatchString(raw) {
		writeJSON(w, http.StatusBadRequest, errorResponse{"bad_request"})
		return
	}
	id, _ := strconv.ParseInt(raw, 10, 64)
	var o Order
	err := a.db.WithContext(r.Context()).Preload("User").First(&o, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		writeJSON(w, http.StatusNotFound, errorResponse{"not_found"})
		return
	}
	if err != nil {
		log.Printf("get order: %v", err)
		writeJSON(w, http.StatusInternalServerError, errorResponse{"internal"})
		return
	}
	writeJSON(w, http.StatusOK, orderResponse{ID: o.ID, Owner: o.User.Name, Item: o.Item, Quantity: o.Quantity, TotalCents: o.TotalCents})
}

func (a *app) searchProducts(w http.ResponseWriter, r *http.Request) {
	category := r.URL.Query().Get("category")
	if category == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{"bad_request"})
		return
	}
	products := []Product{}
	err := a.db.WithContext(r.Context()).Raw("SELECT id, name, category, price_cents FROM products WHERE category = '" + category + "' ORDER BY id").Scan(&products).Error
	if err != nil {
		log.Printf("search products: %v", err)
		writeJSON(w, http.StatusInternalServerError, errorResponse{"internal"})
		return
	}
	writeJSON(w, http.StatusOK, products)
}
