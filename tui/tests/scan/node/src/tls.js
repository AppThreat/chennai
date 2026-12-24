const crypto = require('crypto');
const https = require('https');

module.exports = (app, key, cert) => {
  https.createServer({ key, cert, minVersion: 'TLSv1' }, app).listen(8443); // scan: old-tls-version
  https.createServer({ key, cert, minVersion: 'TLSv1.2' }, app).listen(8444);
  crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }); // scan: short-key
  crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
};
