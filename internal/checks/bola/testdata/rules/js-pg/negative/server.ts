// Fixture: Express handlers with an owner check or without a path-parameter source.
import express, { Request, Response } from 'express';
import { Pool } from 'pg';

const pool = new Pool();

// A query parameter is not a source.
async function searchProducts(req: Request, res: Response): Promise<void> {
  const result = await pool.query(`SELECT id, name FROM products WHERE category = '${req.query.category}'`);
  res.json(result.rows);
}

// Query condition.
async function getOrder(req: Request, res: Response): Promise<void> {
  const result = await pool.query('SELECT id, item FROM orders WHERE id = $1 AND owner_id = $2', [
    req.params.id,
    res.locals.principal.id,
  ]);
  res.json(result.rows[0]);
}

// Code comparison after the fetch.
async function getNote(req: Request, res: Response): Promise<void> {
  const result = await pool.query('SELECT id, user_id, body FROM notes WHERE id = $1', [req.params.id]);
  const note = result.rows[0];
  if (!note || note.user_id !== res.locals.principal.id) {
    res.status(404).json({ error: 'not_found' });
    return;
  }
  res.json(note);
}

const app = express();
app.get('/products/search', searchProducts);
app.get('/orders/:id', getOrder);
app.get('/notes/:id', getNote);
app.listen(8080);
