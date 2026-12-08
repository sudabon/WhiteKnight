// Fixture: Express handlers whose mysql2 access carries an owner check.
const express = require('express');
const mysql = require('mysql2/promise');

const pool = mysql.createPool({});
const app = express();

// Query condition.
app.get('/orders/:id', async (req, res) => {
  const [rows] = await pool.execute('SELECT id, item FROM orders WHERE id = ? AND tenant_id = ?', [
    req.params.id,
    req.user.tenantId,
  ]);
  res.json(rows[0]);
});

// Code comparison after the fetch.
app.get('/accounts/:id', async (req, res) => {
  const [rows] = await pool.query('SELECT id, accountId FROM accounts WHERE id = ?', [req.params.id]);
  if (rows[0].accountId != req.user.accountId) {
    res.status(404).end();
    return;
  }
  res.json(rows[0]);
});

app.listen(8080);
