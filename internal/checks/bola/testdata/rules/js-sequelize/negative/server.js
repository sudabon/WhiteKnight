// Fixture: Express handlers whose Sequelize filters carry the owner condition.
const express = require('express');
const { Order, Invoice } = require('./models');

const app = express();

app.get('/orders/:id', async (req, res) => {
  const order = await Order.findOne({ where: { id: req.params.id, userId: req.user.id } });
  res.json(order);
});

app.get('/invoices/:id', async (req, res) => {
  const invoices = await Invoice.findAll({ where: { id: req.params['id'], 'tenant_id': req.user.tenantId } });
  res.json(invoices);
});

app.listen(8080);
