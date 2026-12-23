const crypto = require('crypto');
const https = require('https');

function store(password, salt) {
  return crypto.createHash('sha256').update(salt + password).digest('hex'); // scan: weak-password-hash
}

function storeSlowly(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function seal(key, text) {
  const cipher = crypto.createCipheriv('aes-256-ecb', key, null); // scan: weak-cipher
  return cipher.update(text, 'utf8', 'hex') + cipher.final('hex');
}

function sealWithCheck(key, nonce, text) {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  return cipher.update(text, 'utf8', 'hex') + cipher.final('hex');
}

function resetToken() {
  const token = Math.random().toString(36).slice(2); // scan: predictable-secret
  return token;
}

function resetTokenStrong() {
  const token = crypto.randomBytes(16).toString('hex');
  return token;
}

function balance(account, done) {
  return https.get({ host: 'bank.example', path: account, rejectUnauthorized: false }, done); // scan: certificate-check-off
}

function balanceChecked(account, done) {
  return https.get({ host: 'bank.example', path: account }, done);
}

module.exports = { store, storeSlowly, seal, sealWithCheck, resetToken, resetTokenStrong, balance, balanceChecked };
