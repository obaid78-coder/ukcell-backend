const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { pool, initDB } = require('./db');
require('dotenv').config();

const app = express();

// ── MIDDLEWARE ────────────────────────────────────────────────
app.use(cors({
  origin: process.env.FRONTEND_URL || '*',
  credentials: true,
}));
app.use(express.json());

// ── AUTH MIDDLEWARE ───────────────────────────────────────────
const auth = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token provided' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
};

const adminOnly = (req, res, next) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
};

// ── HEALTH CHECK ──────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', message: '🇬🇧 🇵🇰 Ukcell API is running', timestamp: new Date() });
});

// ── AUTH ROUTES ───────────────────────────────────────────────

// SIGNUP
app.post('/api/auth/signup', async (req, res) => {
  const { name, email, password, phone } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Name, email and password are required' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });

  try {
    const existing = await pool.query(`SELECT id FROM users WHERE email = $1`, [email.toLowerCase()]);
    if (existing.rows.length > 0) return res.status(400).json({ error: 'Email already registered' });

    const hashed = await bcrypt.hash(password, 10);
    const { rows } = await pool.query(
      `INSERT INTO users (name, email, password, phone, role) VALUES ($1, $2, $3, $4, 'user') RETURNING id, name, email, phone, role, created_at`,
      [name.trim(), email.toLowerCase().trim(), hashed, phone || null]
    );

    const user = rows[0];
    const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.status(201).json({ token, user });
  } catch (err) {
    console.error('Signup error:', err.message);
    res.status(500).json({ error: 'Server error during signup' });
  }
});

// LOGIN
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password are required' });

  try {
    const { rows } = await pool.query(`SELECT * FROM users WHERE email = $1`, [email.toLowerCase().trim()]);
    if (rows.length === 0) return res.status(400).json({ error: 'Invalid email or password' });

    const user = rows[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).json({ error: 'Invalid email or password' });

    const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });
    const { password: _, ...safeUser } = user;
    res.json({ token, user: safeUser });
  } catch (err) {
    console.error('Login error:', err.message);
    res.status(500).json({ error: 'Server error during login' });
  }
});

// GET CURRENT USER
app.get('/api/auth/me', auth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, name, email, phone, role, created_at FROM users WHERE id = $1`,
      [req.user.id]
    );
    if (rows.length === 0) return res.status(404).json({ error: 'User not found' });
    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ── APPLICATIONS ──────────────────────────────────────────────

// GET applications (admin sees all, user sees own)
app.get('/api/applications', auth, async (req, res) => {
  try {
    let query, params;
    if (req.user.role === 'admin') {
      query = `
        SELECT a.*, u.name as user_name, u.email as user_email
        FROM applications a
        LEFT JOIN users u ON a.user_id = u.id
        ORDER BY a.submitted_at DESC
      `;
      params = [];
    } else {
      query = `SELECT * FROM applications WHERE user_id = $1 ORDER BY submitted_at DESC`;
      params = [req.user.id];
    }
    const { rows } = await pool.query(query, params);
    res.json(rows);
  } catch (err) {
    console.error('Get applications error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

// CREATE application
app.post('/api/applications', auth, async (req, res) => {
  const { type, country, purpose, travel_date } = req.body;
  if (!type) return res.status(400).json({ error: 'Visa type is required' });

  try {
    const { rows } = await pool.query(
      `INSERT INTO applications (user_id, type, country, purpose, travel_date, status, notes)
       VALUES ($1, $2, $3, $4, $5, 'pending', '') RETURNING *`,
      [req.user.id, type, country || 'United Kingdom', purpose || '', travel_date || null]
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    console.error('Create application error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

// UPDATE application (admin only — status + notes)
app.patch('/api/applications/:id', auth, adminOnly, async (req, res) => {
  const { status, notes } = req.body;
  try {
    const { rows } = await pool.query(
      `UPDATE applications SET status = COALESCE($1, status), notes = COALESCE($2, notes)
       WHERE id = $3 RETURNING *`,
      [status || null, notes !== undefined ? notes : null, req.params.id]
    );
    if (rows.length === 0) return res.status(404).json({ error: 'Application not found' });
    res.json(rows[0]);
  } catch (err) {
    console.error('Update application error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

// ── ENROLLMENTS ───────────────────────────────────────────────

// GET enrollments
app.get('/api/enrollments', auth, async (req, res) => {
  try {
    let query, params;
    if (req.user.role === 'admin') {
      query = `
        SELECT e.*, u.name as user_name, u.email as user_email
        FROM enrollments e
        LEFT JOIN users u ON e.user_id = u.id
        ORDER BY e.start_date DESC
      `;
      params = [];
    } else {
      query = `SELECT * FROM enrollments WHERE user_id = $1 ORDER BY start_date DESC`;
      params = [req.user.id];
    }
    const { rows } = await pool.query(query, params);
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// CREATE enrollment
app.post('/api/enrollments', auth, async (req, res) => {
  const { course } = req.body;
  if (!course) return res.status(400).json({ error: 'Course name is required' });

  try {
    const startDate = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    const { rows } = await pool.query(
      `INSERT INTO enrollments (user_id, course, progress, status, start_date)
       VALUES ($1, $2, 0, 'active', $3) RETURNING *`,
      [req.user.id, course, startDate]
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// UPDATE enrollment progress (admin only)
app.patch('/api/enrollments/:id', auth, adminOnly, async (req, res) => {
  const { progress, status } = req.body;
  try {
    const { rows } = await pool.query(
      `UPDATE enrollments SET
        progress = COALESCE($1, progress),
        status = COALESCE($2, status)
       WHERE id = $3 RETURNING *`,
      [progress !== undefined ? parseInt(progress) : null, status || null, req.params.id]
    );
    if (rows.length === 0) return res.status(404).json({ error: 'Enrollment not found' });
    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ── ANNOUNCEMENTS ─────────────────────────────────────────────

// GET all announcements (public)
app.get('/api/announcements', async (req, res) => {
  try {
    const { rows } = await pool.query(`SELECT * FROM announcements ORDER BY date DESC`);
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// CREATE announcement (admin only)
app.post('/api/announcements', auth, adminOnly, async (req, res) => {
  const { title, body, priority } = req.body;
  if (!title || !body) return res.status(400).json({ error: 'Title and body are required' });

  try {
    const { rows } = await pool.query(
      `INSERT INTO announcements (title, body, priority) VALUES ($1, $2, $3) RETURNING *`,
      [title, body, priority || 'medium']
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// DELETE announcement (admin only)
app.delete('/api/announcements/:id', auth, adminOnly, async (req, res) => {
  try {
    const { rows } = await pool.query(`DELETE FROM announcements WHERE id = $1 RETURNING id`, [req.params.id]);
    if (rows.length === 0) return res.status(404).json({ error: 'Announcement not found' });
    res.json({ success: true, id: rows[0].id });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ── USERS (admin only) ────────────────────────────────────────

// GET all users
app.get('/api/users', auth, adminOnly, async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, name, email, phone, role, created_at FROM users WHERE role != 'admin' ORDER BY created_at DESC`
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// GET user stats for admin
app.get('/api/users/:id/stats', auth, adminOnly, async (req, res) => {
  try {
    const { rows: apps } = await pool.query(`SELECT COUNT(*) FROM applications WHERE user_id = $1`, [req.params.id]);
    const { rows: enrs } = await pool.query(`SELECT COUNT(*) FROM enrollments WHERE user_id = $1`, [req.params.id]);
    res.json({ applications: parseInt(apps[0].count), enrollments: parseInt(enrs[0].count) });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ── START SERVER ──────────────────────────────────────────────
const PORT = process.env.PORT || 5000;

initDB().then(() => {
  app.listen(PORT, () => {
    console.log(`🚀 Ukcell server running on port ${PORT}`);
    console.log(`🇬🇧 🇵🇰 Serving UK, Pakistan & Azad Kashmir`);
  });
}).catch(err => {
  console.error('❌ Failed to start server:', err.message);
  process.exit(1);
});
