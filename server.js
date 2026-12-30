const path = require('path');
const crypto = require('crypto');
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

function sendVerifyLink(email, link) {
  setTimeout(() => {
    console.log('Verify email:', email, link);
  }, 0);
}

async function checkUser(req, res, next) {
  if (!req.session.userId) {
    return res.redirect('/login');
  }

  try {
    const result = await pool.query(
      'SELECT id, name, email, status, is_verified, last_login_at, created_at FROM users WHERE id = $1',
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
  } catch (err) {
    console.error('checkUser error:', err);
    res.status(500).send('Session check failed.');
  }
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
    return res.status(400).send('Fill in all fields.');
  }

  try {
    const cleanEmail = email.trim().toLowerCase();
    const hash = await bcrypt.hash(password, 10);
    const token = crypto.randomBytes(16).toString('hex');

    const result = await pool.query(
      `INSERT INTO users (name, email, password_hash, verification_token)
       VALUES ($1, $2, $3, $4)
       RETURNING id`,
      [name.trim(), cleanEmail, hash, token]
    );

    const link = 'https://' + req.get('host') + '/verify?token=' + token;
    sendVerifyLink(cleanEmail, link);

    req.session.userId = result.rows[0].id;
    res.status(201).send('Registered. Confirmation link sent.');
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).send('Email already exists.');
    }
    console.error('Register error:', err);
    res.status(500).send('Registration failed.');
  }
});

app.get('/verify', async (req, res) => {
  const token = req.query.token;
  if (!token) {
    return res.status(400).send('No token');
  }

  try {
    const found = await pool.query(
      'SELECT id, status FROM users WHERE verification_token = $1',
      [token]
    );

    const user = found.rows[0];
    if (!user) {
      return res.status(404).send('Invalid token');
    }

    const nextStatus = user.status === 'blocked' ? 'blocked' : 'active';

    await pool.query(
      'UPDATE users SET is_verified = true, verification_token = NULL, status = $1 WHERE id = $2',
      [nextStatus, user.id]
    );

    res.send('Email verified');
  } catch (err) {
    console.error('Verify error:', err);
    res.status(500).send('Verification failed.');
  }
});

app.post('/login', async (req, res) => {
  const { email, password } = req.body;

  try {
    const result = await pool.query(
      'SELECT id, password_hash, status FROM users WHERE email = $1',
      [email.trim().toLowerCase()]
    );

    const user = result.rows[0];
    if (!user) {
      return res.status(401).send('Invalid email or password.');
    }

    if (user.status === 'blocked') {
      return res.status(403).send('Account is blocked.');
    }

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) {
      return res.status(401).send('Invalid email or password.');
    }

    await pool.query(
      'UPDATE users SET last_login_at = NOW() WHERE id = $1',
      [user.id]
    );

    req.session.userId = user.id;
    res.redirect('/users-page');
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).send('Login failed.');
  }
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/login');
  });
});

app.get('/users', checkUser, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, name, email, status, is_verified, last_login_at, created_at
       FROM users
       ORDER BY last_login_at DESC NULLS LAST, id ASC`
    );

    res.json({
      currentUser: req.currentUser,
      users: result.rows
    });
  } catch (err) {
    console.error('Load users error:', err);
    res.status(500).send('Failed to load users.');
  }
});

app.post('/users/block', checkUser, async (req, res) => {
  const ids = Array.isArray(req.body.ids) ? req.body.ids : [];
  if (ids.length === 0) {
    return res.status(400).send('Select at least one user.');
  }

  try {
    await pool.query(
      "UPDATE users SET status = 'blocked' WHERE id = ANY($1::int[])",
      [ids]
    );

    if (ids.includes(req.currentUser.id)) {
      return req.session.destroy(() => res.status(403).send('Blocked'));
    }

    res.send('OK');
  } catch (err) {
    console.error('Block error:', err);
    res.status(500).send('Failed to block users.');
  }
});

app.post('/users/unblock', checkUser, async (req, res) => {
  const ids = Array.isArray(req.body.ids) ? req.body.ids : [];
  if (ids.length === 0) {
    return res.status(400).send('Select at least one user.');
  }

  try {
    await pool.query(
      "UPDATE users SET status = 'active' WHERE id = ANY($1::int[])",
      [ids]
    );

    res.send('OK');
  } catch (err) {
    console.error('Unblock error:', err);
    res.status(500).send('Failed to unblock users.');
  }
});

app.post('/users/delete', checkUser, async (req, res) => {
  const ids = Array.isArray(req.body.ids) ? req.body.ids : [];
  if (ids.length === 0) {
    return res.status(400).send('Select at least one user.');
  }

  try {
    await pool.query(
      'DELETE FROM users WHERE id = ANY($1::int[])',
      [ids]
    );

    if (ids.includes(req.currentUser.id)) {
      return req.session.destroy(() => res.status(401).send('Deleted'));
    }

    res.send('OK');
  } catch (err) {
    console.error('Delete error:', err);
    res.status(500).send('Failed to delete users.');
  }
});

app.post('/users/delete-unverified', checkUser, async (req, res) => {
  try {
    const deleted = await pool.query(
      'DELETE FROM users WHERE is_verified = false RETURNING id'
    );

    const deletedIds = deleted.rows.map((r) => r.id);
    if (deletedIds.includes(req.currentUser.id)) {
      return req.session.destroy(() => res.status(401).send('Deleted'));
    }

    res.send('OK');
  } catch (err) {
    console.error('Delete unverified error:', err);
    res.status(500).send('Failed to delete unverified users.');
  }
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