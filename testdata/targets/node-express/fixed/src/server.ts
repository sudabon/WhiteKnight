// Customer orders and a product search.
import express, { NextFunction, Request, Response } from 'express';
import { Pool } from 'pg';

interface Principal {
  id: number;
  name: string;
  role: string;
}

const ORDER_ID = /^[1-9][0-9]{0,8}$/;

const pool = new Pool({ connectionString: process.env.DATABASE_URL, connectionTimeoutMillis: 2000 });
// An idle client fails when the database goes away; the next query reconnects.
pool.on('error', (err) => console.error('idle database client:', err.message));

const tokens = new Map<string, Principal>();

// loadTokens reads the users once at startup, waiting for the database.
async function loadTokens(): Promise<void> {
  const deadline = Date.now() + 60_000;
  for (;;) {
    try {
      const result = await pool.query('SELECT id, name, role, api_token FROM users');
      for (const row of result.rows) {
        tokens.set(row.api_token, { id: row.id, name: row.name, role: row.role });
      }
      return;
    } catch (err) {
      if (Date.now() > deadline) {
        throw err;
      }
      console.error('waiting for the database:', (err as Error).message);
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
}

function requireToken(req: Request, res: Response, next: NextFunction): void {
  const header = req.get('authorization') ?? '';
  const principal = header.startsWith('Bearer ') ? tokens.get(header.slice('Bearer '.length)) : undefined;
  if (!principal) {
    res.status(401).json({ error: 'unauthorized' });
    return;
  }
  res.locals.principal = principal;
  next();
}

async function healthz(_req: Request, res: Response): Promise<void> {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok' });
  } catch (err) {
    console.error('health check:', (err as Error).message);
    res.status(503).json({ error: 'unavailable' });
  }
}

async function getOrder(req: Request, res: Response): Promise<void> {
  const raw = String(req.params.id);
  if (!ORDER_ID.test(raw)) {
    res.status(400).json({ error: 'bad_request' });
    return;
  }
  const result = await pool.query(
    'SELECT o.id, u.name AS owner, o.user_id, o.item, o.quantity, o.total_cents FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = $1',
    [Number(raw)],
  );
  const order = result.rows[0];
  if (!order) {
    res.status(404).json({ error: 'not_found' });
    return;
  }
  if (order.user_id !== res.locals.principal.id) {
    res.status(404).json({ error: 'not_found' });
    return;
  }
  res.json({ id: order.id, owner: order.owner, item: order.item, quantity: order.quantity, total_cents: order.total_cents });
}

async function searchProducts(req: Request, res: Response): Promise<void> {
  const category = req.query.category;
  if (typeof category !== 'string' || category === '') {
    res.status(400).json({ error: 'bad_request' });
    return;
  }
  const result = await pool.query(
    'SELECT id, name, category, price_cents FROM products WHERE category = $1 ORDER BY id',
    [category],
  );
  res.json(result.rows.map((p) => ({ id: p.id, name: p.name, category: p.category, price_cents: p.price_cents })));
}

const app = express();
app.disable('x-powered-by');
app.disable('etag');
app.get('/healthz', healthz);
app.get('/orders/:id', requireToken, getOrder);
app.get('/products/search', searchProducts);
app.use((_req: Request, res: Response) => {
  res.status(404).json({ error: 'not_found' });
});
// Rejected handlers land here; details go to the log only.
app.use((err: Error, req: Request, res: Response, _next: NextFunction) => {
  console.error(`${req.method} ${req.path}:`, err.message);
  if (res.headersSent) {
    return;
  }
  res.status(500).json({ error: 'internal' });
});

loadTokens()
  .then(() => {
    app.listen(8080, () => console.log('listening on :8080'));
  })
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
