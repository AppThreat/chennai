const express = require('express');
const session = require('express-session');
const mysql = require('mysql2');

const app = express();
const db = mysql.createConnection({});
app.use(session({ secret: process.env.SESSION_KEY, resave: false, saveUninitialized: false }));

function requireLogin(req, res, next) {
  if (!req.session.uid) return res.status(401).end();
  next();
}

app.get('/orders/:id', requireLogin, (req, res) => {
  db.query('SELECT * FROM orders WHERE id = ? AND uid = ?', [req.params.id, req.session.uid], (error, rows) => res.json(rows));
});

app.get('/orders/:id/invoice', requireLogin, (req, res) => {
  db.query('SELECT invoices.* FROM invoices JOIN orders ON orders.id = invoices.order_id WHERE orders.id = ? AND orders.uid = ?', [req.params.id, req.session.uid], (error, rows) => res.json(rows));
});

app.listen(3000);
