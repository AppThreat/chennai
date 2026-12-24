const express = require('express');
const fs = require('fs');
const path = require('path');
const { exec, execFile } = require('child_process');
const mysql = require('mysql2');

const app = express();
const db = mysql.createConnection({ host: 'localhost' });
const FILES = '/srv/files';

app.get('/dns', (req, res) => {
  const name = req.query.name;
  exec('dig ' + name, (error, stdout) => { // scan: command-injection
    res.json({ stdout });
  });
});

app.get('/dns-list', (req, res) => {
  const name = req.query.name;
  execFile('dig', [name], (error, stdout) => {
    res.json({ stdout });
  });
});

app.get('/orders', (req, res) => {
  const status = req.query.status;
  db.query("SELECT * FROM orders WHERE status = '" + status + "'", (error, rows) => { // scan: sql-injection
    res.json(rows);
  });
});

app.get('/orders-bound', (req, res) => {
  const status = req.query.status;
  db.query('SELECT * FROM orders WHERE status = ?', [status], (error, rows) => {
    res.json(rows);
  });
});

app.get('/file', (req, res) => {
  const name = req.query.name;
  const text = fs.readFileSync(path.join(FILES, name), 'utf8'); // scan: path-traversal
  res.json({ text });
});

app.get('/file-checked', (req, res) => {
  const name = req.query.name;
  const full = path.resolve(FILES, name);
  if (!full.startsWith(FILES + path.sep)) {
    return res.status(404).json({});
  }
  const text = fs.readFileSync(full, 'utf8');
  res.json({ text });
});

app.get('/calc', (req, res) => {
  const formula = req.query.formula;
  const value = eval(formula); // scan: code-injection
  res.json({ value });
});

app.get('/hello', (req, res) => {
  const name = req.query.name;
  res.send('<h1>Hello ' + name + '</h1>'); // scan: cross-site-scripting
});

app.get('/hello-data', (req, res) => {
  const name = req.query.name;
  res.send({ name });
});

app.get('/go', (req, res) => {
  const next = req.query.next;
  res.redirect(next); // scan: open-redirect
});

app.get('/go-item', (req, res) => {
  const item = req.query.item;
  res.redirect('/items/' + item);
});

app.listen(3000);
