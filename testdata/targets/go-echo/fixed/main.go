// Command ordersapi serves customer orders and a product search.
package main

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/labstack/echo/v4"
)

type principal struct {
	ID   int64
	Name string
	Role string
}

type order struct {
	ID         int64  `json:"id"`
	Owner      string `json:"owner"`
	Item       string `json:"item"`
	Quantity   int64  `json:"quantity"`
	TotalCents int64  `json:"total_cents"`
	UserID     int64  `json:"-"`
}

type product struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Category   string `json:"category"`
	PriceCents int64  `json:"price_cents"`
}

type errorResponse struct {
	Error string `json:"error"`
}

var orderIDPattern = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

type app struct {
	db     *sql.DB
	tokens map[string]principal
}

func main() {
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	tokens, err := loadTokens(db)
	if err != nil {
		log.Fatal(err)
	}
	a := &app{db: db, tokens: tokens}

	e := echo.New()
	e.HideBanner = true
	e.HidePort = true
	e.HTTPErrorHandler = handleError
	e.GET("/healthz", a.healthz)
	e.GET("/orders/:id", a.getOrder, a.requireToken)
	e.GET("/products/search", a.searchProducts)

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           e,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Printf("listening on %s", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}

// loadTokens reads the users once at startup, waiting for the database.
func loadTokens(db *sql.DB) (map[string]principal, error) {
	deadline := time.Now().Add(60 * time.Second)
	for {
		tokens, err := queryTokens(db)
		if err == nil {
			return tokens, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		log.Printf("waiting for the database: %v", err)
		time.Sleep(time.Second)
	}
}

func queryTokens(db *sql.DB) (map[string]principal, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx, "SELECT id, name, role, api_token FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tokens := make(map[string]principal)
	for rows.Next() {
		var p principal
		var token string
		if err := rows.Scan(&p.ID, &p.Name, &p.Role, &token); err != nil {
			return nil, err
		}
		tokens[token] = p
	}
	return tokens, rows.Err()
}

func (a *app) requireToken(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		token, ok := strings.CutPrefix(c.Request().Header.Get("Authorization"), "Bearer ")
		p, known := a.tokens[token]
		if !ok || !known {
			return c.JSON(http.StatusUnauthorized, errorResponse{"unauthorized"})
		}
		c.Set("principal", p)
		return next(c)
	}
}

func (a *app) healthz(c echo.Context) error {
	ctx, cancel := context.WithTimeout(c.Request().Context(), 2*time.Second)
	defer cancel()
	if err := a.db.PingContext(ctx); err != nil {
		log.Printf("health check: %v", err)
		return c.JSON(http.StatusServiceUnavailable, errorResponse{"unavailable"})
	}
	return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
}

func (a *app) getOrder(c echo.Context) error {
	raw := c.Param("id")
	if !orderIDPattern.MatchString(raw) {
		return c.JSON(http.StatusBadRequest, errorResponse{"bad_request"})
	}
	id, _ := strconv.ParseInt(raw, 10, 64)
	var o order
	err := a.db.QueryRowContext(c.Request().Context(),
		"SELECT o.id, u.name, o.user_id, o.item, o.quantity, o.total_cents FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = $1", id).
		Scan(&o.ID, &o.Owner, &o.UserID, &o.Item, &o.Quantity, &o.TotalCents)
	if errors.Is(err, sql.ErrNoRows) {
		return c.JSON(http.StatusNotFound, errorResponse{"not_found"})
	}
	if err != nil {
		return err
	}
	if o.UserID != c.Get("principal").(principal).ID {
		return c.JSON(http.StatusNotFound, errorResponse{"not_found"})
	}
	return c.JSON(http.StatusOK, o)
}

func (a *app) searchProducts(c echo.Context) error {
	category := c.QueryParam("category")
	if category == "" {
		return c.JSON(http.StatusBadRequest, errorResponse{"bad_request"})
	}
	rows, err := a.db.QueryContext(c.Request().Context(),
		"SELECT id, name, category, price_cents FROM products WHERE category = $1 ORDER BY id", category)
	if err != nil {
		return err
	}
	defer rows.Close()
	products := []product{}
	for rows.Next() {
		var p product
		if err := rows.Scan(&p.ID, &p.Name, &p.Category, &p.PriceCents); err != nil {
			return err
		}
		products = append(products, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, products)
}

// handleError answers every error with a fixed JSON body; details go to the log only.
func handleError(err error, c echo.Context) {
	if c.Response().Committed {
		return
	}
	status, code := http.StatusInternalServerError, "internal"
	var he *echo.HTTPError
	switch {
	case errors.As(err, &he) && he.Code == http.StatusNotFound:
		status, code = http.StatusNotFound, "not_found"
	case errors.As(err, &he) && he.Code == http.StatusMethodNotAllowed:
		status, code = http.StatusMethodNotAllowed, "method_not_allowed"
	case errors.As(err, &he) && he.Code < http.StatusInternalServerError:
		status, code = http.StatusBadRequest, "bad_request"
	default:
		log.Printf("%s %s: %v", c.Request().Method, c.Request().URL.Path, err)
	}
	if err := c.JSON(status, errorResponse{code}); err != nil {
		log.Printf("write error response: %v", err)
	}
}
