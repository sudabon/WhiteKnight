import express from 'express';

const app = express();
const ordersRouter = express.Router();

function authMiddleware(_req: any, _res: any, next: any) {
  next();
}

function getOrder(_req: any, res: any) {
  res.json({});
}

function updateOrder(_req: any, res: any) {
  res.json({});
}

function healthz(_req: any, res: any) {
  res.json({ ok: true });
}

ordersRouter.route('/orders/:id').get(getOrder).post(updateOrder);
app.use('/api', ordersRouter);
app.get('/healthz', authMiddleware, healthz);
app.all('/fallback', healthz);
