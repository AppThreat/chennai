// Weak values that get to a call through a name, and values that only look weak.
const crypto = require('crypto');
const https = require('https');

const ALGORITHM = 'des-ede3';
const open = { rejectUnauthorized: false };
const closed = { rejectUnauthorized: true };

exports.seal = (key) => crypto.createCipheriv(ALGORITHM, key, null); // scan: weak-cipher

exports.balance = (path, done) => https.get(path, open, done); // scan: certificate-check-off

exports.balanceChecked = (path, done) => https.get(path, closed, done);

exports.digest = (password) => {
  const hash = crypto.createHash('md5');
  hash.update(password); // scan: weak-password-hash
  return hash.digest('hex');
};

exports.digestOfPage = (page) => {
  const hint = 'the password is not used here';
  return crypto.createHash('md5').update(page).digest('hex') + hint.length;
};

exports.makePassword = function makePassword() {
  const length = Math.floor(Math.random() * 40) + 24;
  return crypto.randomBytes(length).toString('hex');
};
