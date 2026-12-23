const axios = require("axios");
const express = require("express");

const PAGES = new Map([
  ["home", "https://www.example.com/"],
  ["news", "https://news.example.com/"],
]);

const app = express();
app.use(express.json());

app.post("/preview", async (req, res) => {
  const target = PAGES.get(req.body.page);
  if (!target) return res.status(404).end();
  const page = await axios.get(target, { timeout: 2000, maxRedirects: 0 });
  const title = /<title>([^<]*)/.exec(page.data);
  res.json({ title: title ? title[1] : null });
});

app.listen(8080);
