package sample

import "database/sql"

type ctx interface {
	Param(string) string
}

func getOrder(c ctx, db *sql.DB) {
	id := c.Param("id")
	_, _ = db.Query("SELECT * FROM orders WHERE id = " + id)
}
