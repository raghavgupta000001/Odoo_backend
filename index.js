require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');

const authRouter = require('./routes/auth');
const { verifyToken } = require('./middleware/auth');
const db = require('./db');

const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json());

// Test route
app.get('/', (req, res) => res.json({ status: 'ok', service: 'workzen-backend' }));

// Auth routes
app.use('/api/auth', authRouter);

// Protected route (only accessible after login)
app.get('/api/me', verifyToken, async (req, res) => {
  try {
    const userId = req.user.id;
    const { rows } = await db.query('SELECT id, name, email, login_id, company_name FROM users WHERE id=$1', [userId]);
    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'server error' });
  }
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
