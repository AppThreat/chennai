const express = require('express');

const router = express.Router();
const PAGES = { home: '/home', orders: '/orders' };

function pageAddress(name) {
  if (name === 'orders') {
    return PAGES.orders;
  }
  return PAGES[name];
}

function loggedAddress(name) {
  if (!PAGES[name]) {
    console.log('unknown page', name);
  }
  return name;
}

router.get('/go', (req, res) => {
  res.redirect(pageAddress(req.query.page));
});

router.get('/go-logged', (req, res) => {
  res.redirect(loggedAddress(req.query.page)); // scan: open-redirect
});

module.exports = router;
