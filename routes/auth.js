const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const db = require('../db');

const router = express.Router();
const SALT_ROUNDS = Number(process.env.SALT_ROUNDS) || 10;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';

// Helper function to generate Login ID
async function generateLoginId(companyName, fullName) {
  const companyCode = (companyName || 'ZZ').slice(0, 2).toUpperCase();
  const [first, last = ''] = fullName.trim().split(/\s+/);
  const first2 = first ? first.slice(0, 2).toUpperCase() : 'XX';
  const last2 = last ? last.slice(0, 2).toUpperCase() : 'YY';
  const year = new Date().getFullYear();

  const { rows } = await db.query(
    'SELECT COUNT(*) AS count FROM users WHERE EXTRACT(YEAR FROM date_joined) = $1',
    [year]
  );
  const serial = String(Number(rows[0].count) + 1).padStart(4, '0');
  return `${companyCode}${first2}${last2}${year}${serial}`;
}

// SIGNUP
router.post('/signup', async (req, res) => {
  try {
    const { company_name, name, email, phone, password, confirm_password } = req.body;
    if (!name || !email || !password || !company_name)
      return res.status(400).json({ error: 'Missing fields' });
    if (password !== confirm_password)
      return res.status(400).json({ error: 'Passwords do not match' });

    const existing = await db.query('SELECT id FROM users WHERE email=$1', [email]);
    if (existing.rows.length) return res.status(409).json({ error: 'Email already registered' });

    const hashed = await bcrypt.hash(password, SALT_ROUNDS);
    const loginId = await generateLoginId(company_name, name);

    const result = await db.query(
      `INSERT INTO users (login_id, company_name, name, email, phone, password)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, login_id, name, email, company_name`,
      [loginId, company_name, name, email, phone, hashed]
    );

    res.status(201).json({
      message: 'Signup successful',
      user: result.rows[0],
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// LOGIN
router.post('/login', async (req, res) => {
  try {
    const { login_id, email, password } = req.body;
    if ((!login_id && !email) || !password)
      return res.status(400).json({ error: 'Provide login_id or email and password' });

    const { rows } = await db.query(
      'SELECT * FROM users WHERE email=$1 OR login_id=$2',
      [email, login_id]
    );
    const user = rows[0];
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id, login_id: user.login_id }, process.env.JWT_SECRET, {
      expiresIn: JWT_EXPIRES_IN,
    });

    res.json({ message: 'Login successful', token, user: { id: user.id, name: user.name, login_id: user.login_id } });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

module.exports = router;
