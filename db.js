const { Pool } = require('pg');
require('dotenv').config();

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});

const initDB = async () => {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        email VARCHAR(255) UNIQUE NOT NULL,
        password VARCHAR(255) NOT NULL,
        role VARCHAR(50) DEFAULT 'user',
        phone VARCHAR(50),
        created_at TIMESTAMP DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS applications (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        type VARCHAR(100),
        country VARCHAR(100) DEFAULT 'United Kingdom',
        purpose TEXT,
        travel_date VARCHAR(50),
        status VARCHAR(50) DEFAULT 'pending',
        notes TEXT DEFAULT '',
        submitted_at TIMESTAMP DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS enrollments (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        course VARCHAR(255),
        progress INTEGER DEFAULT 0,
        status VARCHAR(50) DEFAULT 'active',
        start_date TIMESTAMP DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS announcements (
        id SERIAL PRIMARY KEY,
        title VARCHAR(255) NOT NULL,
        body TEXT NOT NULL,
        priority VARCHAR(20) DEFAULT 'medium',
        date TIMESTAMP DEFAULT NOW()
      );
    `);

    // Seed admin user if not exists
    const bcrypt = require('bcryptjs');
    const { rows } = await client.query(`SELECT id FROM users WHERE email = 'admin@ukcell.com'`);
    if (rows.length === 0) {
      const hashed = await bcrypt.hash('admin123', 10);
      await client.query(
        `INSERT INTO users (name, email, password, role) VALUES ($1, $2, $3, $4)`,
        ['Admin', 'admin@ukcell.com', hashed, 'admin']
      );
      console.log('✅ Admin user created: admin@ukcell.com / admin123');
    }

    // Seed sample announcement if empty
    const { rows: annRows } = await client.query(`SELECT id FROM announcements LIMIT 1`);
    if (annRows.length === 0) {
      await client.query(
        `INSERT INTO announcements (title, body, priority) VALUES ($1, $2, $3)`,
        [
          'Welcome to Ukcell! 🎉',
          'We proudly serve clients across the United Kingdom, Pakistan and Azad Kashmir. Get in touch today for a free consultation.',
          'high'
        ]
      );
      await client.query(
        `INSERT INTO announcements (title, body, priority) VALUES ($1, $2, $3)`,
        [
          'New IELTS Batch Starting Soon',
          'Our next intensive IELTS preparation batch begins next month. Limited seats available — register now to secure your spot.',
          'medium'
        ]
      );
    }

    console.log('✅ Database tables ready');
  } catch (err) {
    console.error('❌ Database init error:', err.message);
    throw err;
  } finally {
    client.release();
  }
};

module.exports = { pool, initDB };
