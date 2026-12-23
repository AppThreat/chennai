const axios = require("axios");
const express = require("express");

const app = express();
app.use(express.json());

app.post("/preview", async (req, res) => {
  const target = req.body.address;
  const page = await axios.get(target, { timeout: 2000 });
  const title = /<title>([^<]*)/.exec(page.data);
  res.json({ title: title ? title[1] : null });
});

app.listen(8080);
