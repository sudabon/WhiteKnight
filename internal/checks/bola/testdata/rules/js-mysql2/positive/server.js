// Fixture: an Express handler that fetches a row with mysql2 without an owner check.
const express = require('express');
const mysql = require('mysql2/promise');

const pool = mysql.createPool({});
const app = express();

app.get('/orders/:id', async (req, res) => {
  const [rows] = await pool.execute('SELECT id, item FROM orders WHERE id = ?', [req.params.id]);
  res.json(rows[0]);
});

app.listen(8080);
