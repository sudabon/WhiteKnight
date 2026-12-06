// Fixture: an owner key used only to build the response is not an owner check.
const express = require('express');
const { Pool } = require('pg');

const pool = new Pool();
const router = express.Router();

router.get('/notes/:id', async (req, res) => {
  const { rows } = await pool.query('SELECT id, owner FROM notes WHERE id = $1', [req.params['id']]);
  const row = rows[0];
  res.json({ id: row.id, owner: row.owner });
});

module.exports = router;
