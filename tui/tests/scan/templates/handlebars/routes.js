router.post('/profile', async (req, res) => {
  const posts = req.body.posts
  res.render('profile', { bio: req.body.bio, posts, motto: '<i>carpe diem</i>' })
})
