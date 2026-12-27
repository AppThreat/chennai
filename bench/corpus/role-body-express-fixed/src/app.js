const express = require('express');
const session = require('express-session');
const mysql = require('mysql2');

const app = express();
const db = mysql.createConnection({});
app.use(express.json());
app.use(session({ secret: process.env.SESSION_KEY, resave: false, saveUninitialized: false }));

function requireLogin(req, res, next) {
  if (!req.session.uid) return res.status(401).end();
  next();
}

function requireAdmin(req, res, next) {
  if (req.session.role !== 'admin') return res.status(403).end();
  next();
}

function requireStaff(req, res, next) {
  if (req.session.role !== 'admin') return res.status(403).end();
  next();
}

app.post('/users/:id/lock', requireLogin, requireStaff, (req, res) => {
  db.query('UPDATE users SET locked = 1 WHERE id = ?', [req.params.id], () => res.end());
});

app.post('/users/:id/promote', requireLogin, requireAdmin, (req, res) => {
  db.query('UPDATE users SET admin = 1 WHERE id = ?', [req.params.id], () => res.end());
});

app.listen(3000);
