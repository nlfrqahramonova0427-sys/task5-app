

const express = require('express');
const session = require('express-session');
const { pool, createTable } = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(session({
  secret: process.env.SESSION_SECRET || 'dev-secret',
  resave: false,
  saveUninitialized: false
}));

async function checkUser(req, res, next) {
  if (!req.session.userId) {
    return res.redirect('/login');
  }

  const result = await pool.query(
    'SELECT id, name, email, status, is_verified FROM users WHERE id = $1',
    [req.session.userId]
  );

  const user = result.rows[0];
  if (!user || user.status === 'blocked') {
    req.session.destroy(() => {
      res.redirect('/login');
    });
    return;
  }

  req.currentUser = user;
  next();
}

app.get('/health', (req, res) => {
  res.send('OK');
});

createTable()
  .then(() => {
    app.listen(PORT, () => {
      console.log('Server running on port ' + PORT);
    });
  })
  .catch((err) => {
    console.error('DB init error:', err);
  });