const express = require('express')
const app = express()
app.set('view engine', 'ejs')

app.use((req, res, next) => {
  res.locals.from = req.query.from
  next()
})

app.get('/hello', (req, res) => {
  const { name } = req.query
  const clean = DOMPurify.sanitize(name)
  res.render('hello', { name, clean, banner: '<b>Hello</b>' })
})
