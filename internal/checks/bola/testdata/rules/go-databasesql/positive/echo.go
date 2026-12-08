// Fixture: echo handlers that fetch a row by a path parameter without an owner check.
package main

import (
	"database/sql"
	"net/http"

	"github.com/labstack/echo/v4"
)

type app struct{ db *sql.DB }

type order struct {
	ID     int64
	UserID int64
	Item   string
}

func main() {
	a := &app{}
	e := echo.New()
	e.GET("/orders/:id", a.getOrder)
	e.GET("/carts/:id", a.getCart)
	_ = e.Start(":8080")
}

func (a *app) getOrder(c echo.Context) error {
	id := c.Param("id")
	var o order
	err := a.db.QueryRowContext(c.Request().Context(),
		"SELECT o.id, o.user_id, o.item FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = $1", id).
		Scan(&o.ID, &o.UserID, &o.Item)
	if err != nil {
		return c.JSON(http.StatusNotFound, nil)
	}
	return c.JSON(http.StatusOK, o)
}

// A comparison against a literal is not an owner check.
func (a *app) getCart(c echo.Context) error {
	var o order
	if err := a.db.QueryRow("SELECT id, user_id FROM carts WHERE id = $1", c.Param("id")).Scan(&o.ID, &o.UserID); err != nil {
		return c.JSON(http.StatusNotFound, nil)
	}
	if o.UserID == 0 {
		return c.JSON(http.StatusGone, nil)
	}
	return c.JSON(http.StatusOK, o)
}
