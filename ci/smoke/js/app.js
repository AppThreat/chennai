const express = require("express");
const { exec } = require("child_process");

const app = express();
const greeting = "Grüße, 世界";

function ping(host) {
  exec("ping " + host);
}

app.get("/ping", (req, res) => {
  ping(req.query.host);
  res.send(greeting);
});

app.listen(3000);
