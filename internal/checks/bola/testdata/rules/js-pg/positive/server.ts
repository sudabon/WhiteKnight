// Fixture: Express handlers that fetch rows by a path parameter without an owner check.
import express, { Request, Response } from 'express';
import { Pool } from 'pg';

const pool = new Pool();

// A JOIN condition is not an owner check.
async function getOrder(req: Request, res: Response): Promise<void> {
  const result = await pool.query(
    'SELECT o.id, o.item FROM orders o JOIN users u ON o.user_id = u.id WHERE o.id = $1',
    [req.params.id],
  );
  res.json(result.rows[0]);
}

const app = express();
app.get('/orders/:id', getOrder);
app.listen(8080);
