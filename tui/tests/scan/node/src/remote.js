const axios = require('axios');
const cookieParser = require('cookie-parser');
const express = require('express');

module.exports = (app, db) => {
  app.use(cookieParser('kekse')); // scan: hardcoded-secret
  app.use(cookieParser(process.env.COOKIE_SECRET));

  app.get('/preview', async (req, res) => {
    const answer = await fetch(req.query.url); // scan: ssrf
    res.json(await answer.json());
  });

  app.get('/mirror', async (req, res) => {
    const answer = await axios.get(req.query.url); // scan: ssrf
    res.json(answer.data);
  });

  app.get('/partner', async (req, res) => {
    const answer = await fetch('https://partner.example/items/' + req.query.id);
    res.json(await answer.json());
  });

  // A call as a part of the address chooses no more of it than a value does.
  app.get('/partner-encoded', async (req, res) => {
    const answer = await fetch('https://partner.example/items/' + encodeURIComponent(req.query.id));
    res.json(await answer.json());
  });

  app.post('/login', async (req, res) => {
    const user = await db.collection('users').findOne({ name: req.body.name }); // scan: nosql-injection
    res.json({ found: Boolean(user) });
  });

  app.post('/login-text', async (req, res) => {
    const user = await db.collection('users').findOne({ name: String(req.body.name) });
    res.json({ found: Boolean(user) });
  });

  app.get('/color', (req, res) => {
    const color = ['red', 'green'].find(c => c === req.query.color);
    res.json({ color });
  });
};
