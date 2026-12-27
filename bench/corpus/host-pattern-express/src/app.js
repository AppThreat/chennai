const express = require('express');
const session = require('express-session');
const { exec } = require('child_process');

const app = express();
app.use(session({ secret: process.env.SESSION_KEY, resave: false, saveUninitialized: false }));

function requireLogin(req, res, next) {
  if (!req.session.uid) return res.status(401).end();
  next();
}

function okHost(host) {
  return /[a-z0-9]+\.[a-z]{2,}/.test(host);
}

app.get('/ping', requireLogin, (req, res) => {
  const host = req.query.host;
  if (!okHost(host)) return res.status(400).end();
  exec('ping -c1 ' + host, (error, out) => res.send(out));
});

app.listen(3000);
