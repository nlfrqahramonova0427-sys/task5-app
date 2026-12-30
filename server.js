const path = require('path');
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const { pool, createTable } = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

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
  `SELECT id, name, email, status, is_verified, last_login_at, created_at
   FROM users
   ORDER BY last_login_at DESC NULLS LAST, id ASC`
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

app.get('/', (req, res) => {
  res.redirect('/login');
});

app.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/users-page', checkUser, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'users.html'));
});

app.post('/register', async (req, res) => {
  const { name, email, password } = req.body;

  if (!name || !email || !password) {
    return res.status(400).send('Заполни все поля');
  }

  try {
    const hash = await bcrypt.hash(password, 10);

    const result = await pool.query(
      'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id',
      [name.trim(), email.trim().toLowerCase(), hash]
    );

    req.session.userId = result.rows[0].id;
    res.redirect('/users-page');
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).send('Такой email уже зарегистрирован');
    }
    console.error('Register error:', err);
    res.status(500).send('Ошибка при регистрации');
  }
});

app.post('/login', async (req, res) => {
  const { email, password } = req.body;

  const result = await pool.query(
    'SELECT id, password_hash, status FROM users WHERE email = $1',
    [email.trim().toLowerCase()]
  );

  const user = result.rows[0];
  if (!user) {
    return res.status(401).send('Неверный email или пароль');
  }

  if (user.status === 'blocked') {
    return res.status(403).send('Аккаунт заблокирован');
  }

  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) {
    return res.status(401).send('Неверный email или пароль');
  }

  req.session.userId = user.id;
  res.redirect('/users-page');
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/login');
  });
});

app.get('/users', checkUser, async (req, res) => {
  const result = await pool.query(
    'SELECT id, name, email, status, is_verified, created_at FROM users ORDER BY id ASC'
  );

  res.json({
    currentUser: req.currentUser,
    users: result.rows
  });
});

app.post('/users/block', checkUser, async (req, res) => {
  const ids = Array.isArray(req.body.ids) ? req.body.ids : [];
  if (ids.length === 0) {
    return res.status(400).send('Никто не выбран');
  }

 await pool.query(
  'UPDATE users SET last_login_at = NOW() WHERE id = $1',
  [user.id]
);

  if (ids.includes(req.currentUser.id)) {
    return req.session.destroy(() => res.status(403).send('Blocked'));
  }

  res.send('OK');
});

app.post('/users/unblock', checkUser, async (req, res) => {
  const ids = Array.isArray(req.body.ids) ? req.body.ids : [];
  if (ids.length === 0) {
    return res.status(400).send('Никто не выбран');
  }

  await pool.query(
    "UPDATE users SET status = 'active' WHERE id = ANY($1::int[])",
    [ids]
  );

  res.send('OK');
});

app.post('/users/delete', checkUser, async (req, res) => {
  const ids = Array.isArray(req.body.ids) ? req.body.ids : [];
  if (ids.length === 0) {
    return res.status(400).send('Никто не выбран');
  }

  await pool.query(
    'DELETE FROM users WHERE id = ANY($1::int[])',
    [ids]
  );

  if (ids.includes(req.currentUser.id)) {
    return req.session.destroy(() => res.status(401).send('Deleted'));
  }

  res.send('OK');
});

app.post('/users/delete-unverified', checkUser, async (req, res) => {
  const deleted = await pool.query(
    'DELETE FROM users WHERE is_verified = false RETURNING id'
  );

  const deletedIds = deleted.rows.map((r) => r.id);
  if (deletedIds.includes(req.currentUser.id)) {
    return req.session.destroy(() => res.status(401).send('Deleted'));
  }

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