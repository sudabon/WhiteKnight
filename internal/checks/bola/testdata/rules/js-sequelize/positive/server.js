// Fixture: Express handlers that fetch Sequelize models by a path parameter without an owner check.
const express = require('express');
const { Order, Invoice } = require('./models');

const app = express();

app.get('/orders/:id', async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  res.json(order);
});

app.get('/invoices/:id', async (req, res) => {
  const invoice = await Invoice.findOne({ where: { id: req.params.id } });
  res.json(invoice);
});

app.listen(8080);
