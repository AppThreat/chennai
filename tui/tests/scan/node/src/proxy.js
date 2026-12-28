// `axios` is a global here, as in a script that a page or a build tool provides it to.
module.exports = app => {
  const seen = new Map();

  // The address that a request gets says nothing about another request whose answer is put into it.
  app.get('/logged', async (req, res) => {
    await fetch('https://log.example.com/' + axios.get(req.query.url)); // scan: ssrf
    res.end();
  });

  app.get('/forget', (req, res) => {
    seen.delete(`/proxied ${axios.get(req.query.url)}`); // scan: ssrf
    res.end();
  });
};
