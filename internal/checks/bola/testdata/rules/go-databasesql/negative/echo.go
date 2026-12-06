// Fixture: echo handlers with an owner check or without a path-parameter source.
package main

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/labstack/echo/v4"
)

type app struct{ db *sql.DB }

type principal struct{ ID int64 }

type order struct {
	ID     int64
	UserID int64
}

func main() {
	a := &app{}
	e := echo.New()
	e.GET("/orders/:id", a.getOrder)
	e.GET("/products/search", a.searchProducts)
	_ = e.Start(":8080")
}

// Code comparison after the fetch.
func (a *app) getOrder(c echo.Context) error {
	id := c.Param("id")
	user := c.Get("principal").(principal)
	var order order
	err := a.db.QueryRowContext(c.Request().Context(), "SELECT id, user_id FROM orders WHERE id = $1", id).Scan(&order.ID, &order.UserID)
	if errors.Is(err, sql.ErrNoRows) {
		return c.JSON(http.StatusNotFound, nil)
	}
	if order.UserID != user.ID {
		return c.JSON(http.StatusNotFound, nil)
	}
	return c.JSON(http.StatusOK, order)
}

// A query parameter is not a source.
func (a *app) searchProducts(c echo.Context) error {
	rows, err := a.db.Query("SELECT id FROM products WHERE category = $1", c.QueryParam("category"))
	if err != nil {
		return err
	}
	defer rows.Close()
	return c.JSON(http.StatusOK, nil)
}
