
const express = require("express");
const path = require("path");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
require("dotenv").config();

const app = express();

app.use(helmet({   contentSecurityPolicy: false }));
app.use(cors({
  origin: process.env.FRONTEND_URL || true
}));
app.use(express.json());

const PORT = process.env.PORT || 3000;

if (!process.env.DATABASE_URL ||
    !process.env.JWT_SECRET ||
    !process.env.MODERATOR_SECRET) {
  console.error("Missing required environment variables.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false"
    ? false
    : { rejectUnauthorized: false }
});

async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      email VARCHAR(150) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      membership_status VARCHAR(20) DEFAULT 'inactive',
      membership_price INTEGER DEFAULT 0,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS payment_requests (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      amount INTEGER NOT NULL,
      reference VARCHAR(200) UNIQUE NOT NULL,
      status VARCHAR(20) DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      reviewed_at TIMESTAMP
    )
  `);
  // NEW WITHDRAWAL TABLE
  await pool.query(`
    CREATE TABLE IF NOT EXISTS withdrawal_requests (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      account_name VARCHAR(100) NOT NULL,
      bank_name VARCHAR(100) NOT NULL,
      account_number VARCHAR(10) NOT NULL,
      amount INTEGER NOT NULL CHECK (amount >= 5000),
      status VARCHAR(20) DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      reviewed_at TIMESTAMP
    )
  `);
  console.log("Database tables ready.");
}

function createToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({ message: "Please log in." });
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ message: "Session expired. Log in again." });
  }
}

function moderatorAuth(req, res, next) {
  const secret = req.headers["x-moderator-secret"];

  if (!secret || secret !== process.env.MODERATOR_SECRET) {
    return res.status(403).json({ message: "Moderator access denied." });
  }

  next();
}

function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    membershipStatus: user.membership_status,
    membershipPrice: user.membership_price,
    createdAt: user.created_at
  };
}

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/moderator.html", (req, res) => {
  res.sendFile(path.join(__dirname, "moderator.html"));
});

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", database: "connected" });
  } catch (error) {
    res.status(500).json({
      status: "error",
      database: "not connected"
    });
  }
});

app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({
        message: "Name, email and password are required."
      });
    }

    if (password.length < 6) {
      return res.status(400).json({
        message: "Password must contain at least 6 characters."
      });
    }

    const cleanEmail = String(email).trim().toLowerCase();
    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users (name, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING *`,
      [String(name).trim(), cleanEmail, passwordHash]
    );

    const user = result.rows[0];

    res.status(201).json({
      message: "Account created successfully.",
      token: createToken(user),
      user: publicUser(user)
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        message: "This email is already registered."
      });
    }

    console.error(error);
    res.status(500).json({ message: "Registration failed." });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        message: "Email and password are required."
      });
    }

    const result = await pool.query(
      "SELECT * FROM users WHERE email = $1",
      [String(email).trim().toLowerCase()]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({
        message: "Incorrect email or password."
      });
    }

    res.json({
      message: "Login successful.",
      token: createToken(user),
      user: publicUser(user)
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Login failed." });
  }
});

app.get("/api/me", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM users WHERE id = $1",
      [req.user.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ message: "Account not found." });
    }

    res.json({ user: publicUser(result.rows[0]) });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Could not load account." });
  }
});

app.post("/api/payments", auth, async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    const reference = String(req.body.reference || "").trim();

    if (!Number.isInteger(amount) || amount <= 0 || !reference) {
      return res.status(400).json({
        message: "Enter a valid amount and payment reference."
      });
    }

    const result = await pool.query(
      `INSERT INTO payment_requests (user_id, amount, reference)
       VALUES ($1, $2, $3)
       RETURNING id, amount, reference, status, created_at`,
      [req.user.id, amount, reference]
    );

    res.status(201).json({
      message: "Payment submitted for moderator review.",
      payment: result.rows[0]
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        message: "This payment reference has already been submitted."
      });
    }

    console.error(error);
    res.status(500).json({ message: "Could not submit payment." });
  }
});

app.get("/api/payments", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, amount, reference, status, created_at, reviewed_at
       FROM payment_requests
       WHERE user_id = $1
       ORDER BY created_at DESC`,
      [req.user.id]
    );

    res.json({ payments: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Could not load payments." });
  }
});

/* MEMBER WITHDRAWAL ROUTES */

app.post("/api/withdrawals", auth, async (req, res) => {
  try {
    const accountName = String(req.body.accountName || "").trim();
    const bankName = String(req.body.bankName || "").trim();
    const accountNumber = String(req.body.accountNumber || "").trim();
    const amount = Number(req.body.amount);

    if (!accountName || !bankName || !/^\d{10}$/.test(accountNumber)) {
      return res.status(400).json({
        message: "Enter a valid account name, bank and 10-digit account number."
      });
    }

    if (!Number.isInteger(amount) || amount < 5000) {
      return res.status(400).json({
        message: "Minimum withdrawal request is ₦5,000."
      });
    }

    const result = await pool.query(
      `INSERT INTO withdrawal_requests
       (user_id, account_name, bank_name, account_number, amount)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, amount, bank_name, account_number, status, created_at`,
      [req.user.id, accountName, bankName, accountNumber, amount]
    );

    res.status(201).json({
      message: "Withdrawal request submitted for review.",
      withdrawal: result.rows[0]
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      message: "Could not submit withdrawal request."
    });
  }
});

app.get("/api/withdrawals", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, amount, bank_name, account_number, status, created_at, reviewed_at
       FROM withdrawal_requests
       WHERE user_id = $1
       ORDER BY created_at DESC`,
      [req.user.id]
    );

    res.json({ withdrawals: result.rows });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      message: "Could not load withdrawal history."
    });
  }
});

app.get("/api/moderator/payments", moderatorAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT p.id, p.amount, p.reference, p.status,
              p.created_at, u.name, u.email
       FROM payment_requests p
       JOIN users u ON u.id = p.user_id
       ORDER BY p.created_at DESC`
    );

    res.json({ payments: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Could not load payment requests." });
  }
});

app.patch("/api/moderator/payments/:id", moderatorAuth, async (req, res) => {
  const { status } = req.body;

  if (!["approved", "rejected"].includes(status)) {
    return res.status(400).json({
      message: "Status must be approved or rejected."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const result = await client.query(
      `UPDATE payment_requests
       SET status = $1, reviewed_at = CURRENT_TIMESTAMP
       WHERE id = $2 AND status = 'pending'
       RETURNING *`,
      [status, req.params.id]
    );

    if (!result.rows[0]) {
      await client.query("ROLLBACK");
      return res.status(404).json({
        message: "Pending payment request not found."
      });
    }

    const payment = result.rows[0];

    if (status === "approved") {
      await client.query(
        `UPDATE users
         SET membership_status = 'active',
             membership_price = $1
         WHERE id = $2`,
        [payment.amount, payment.user_id]
      );
    }

    await client.query("COMMIT");

    res.json({
      message: `Payment ${status}.`,
      payment
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error(error);
    res.status(500).json({ message: "Could not review payment." });
  } finally {
    client.release();
  }
});
/* MODERATOR WITHDRAWAL ROUTES */

app.get("/api/moderator/withdrawals", moderatorAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT w.id, w.user_id, w.account_name, w.bank_name,
              w.account_number, w.amount, w.status, w.created_at,
              u.name, u.email
       FROM withdrawal_requests w
       JOIN users u ON u.id = w.user_id
       ORDER BY w.created_at DESC`
    );

    res.json({ withdrawals: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      message: "Could not load withdrawal requests."
    });
  }
});

app.patch("/api/moderator/withdrawals/:id", moderatorAuth, async (req, res) => {
  const { status } = req.body;

  if (!["paid", "rejected"].includes(status)) {
    return res.status(400).json({
      message: "Status must be paid or rejected."
    });
  }

  try {
    const result = await pool.query(
      `UPDATE withdrawal_requests
       SET status = $1, reviewed_at = CURRENT_TIMESTAMP
       WHERE id = $2 AND status = 'pending'
       RETURNING *`,
      [status, req.params.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({
        message: "Pending withdrawal request not found."
      });
    }

    res.json({
      message: `Withdrawal marked ${status}.`,
      withdrawal: result.rows[0]
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      message: "Could not review withdrawal request."
    });
  }
});
async function startServer() {
  try {
    await setupDatabase();

    app.listen(PORT, () => {
      console.log(`VENDLYEARN server running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Server startup failed:", error);
    process.exit(1);
  }
}

startServer();
