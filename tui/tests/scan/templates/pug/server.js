app.get('/card', function (req, res) {
  var title = req.query.title
  res.render('card', { title: title, footer: '<hr>' })
})
