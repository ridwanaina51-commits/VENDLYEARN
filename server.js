
const express = require("express");
const path = require("path");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
require("dotenv").config();

const app = express();

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: process.env.FRONTEND_URL || true }));
app.use(express.json());

const PORT = process.env.PORT || 3000;

if (
  !process.env.DATABASE_URL ||
  !process.env.JWT_SECRET ||
  !process.env.MODERATOR_SECRET
) {
  console.error("Missing required environment variables.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false"
    ? false
    : { rejectUnauthorized: false }
});

// VIP prices and their daily reward amounts
const VIP_REWARDS = {
  1000: 150,
  3000: 400,
  6000: 700,
  10000: 2500,
  15000: 4000,
  18000: 5400,
  25000: 8900
};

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

  // Add wallet columns to existing user accounts
  await pool.query(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS wallet_balance BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS total_earnings BIGINT NOT NULL DEFAULT 0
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

  await pool.query(`
    CREATE TABLE IF NOT EXISTS daily_claims (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      vip_price INTEGER NOT NULL,
      reward_amount INTEGER NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS daily_claims_user_date_idx
    ON daily_claims(user_id, created_at DESC)
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS reward_pool (
      id INTEGER PRIMARY KEY,
      available_balance BIGINT NOT NULL DEFAULT 0,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    INSERT INTO reward_pool (id, available_balance)
    VALUES (1, 0)
    ON CONFLICT (id) DO NOTHING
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
    return res.status(401).json({
      message: "Session expired. Log in again."
    });
  }
}

function moderatorAuth(req, res, next) {
  const secret = req.headers["x-moderator-secret"];

  if (!secret || secret !== process.env.MODERATOR_SECRET) {
    return res.status(403).json({
      message: "Moderator access denied."
    });
  }

  next();
}

function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    membershipStatus: user.membership_status,
    membershipPrice: Number(user.membership_price || 0),
    balance: Number(user.wallet_balance || 0),
    totalEarnings: Number(user.total_earnings || 0),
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

// REGISTER
app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({
        message: "Name, email and password are required."
      });
    }

    if (String(password).length < 6) {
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

// LOGIN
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

// CURRENT MEMBER
app.get("/api/me", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM users WHERE id = $1",
      [req.user.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({
        message: "Account not found."
      });
    }

    res.json({ user: publicUser(result.rows[0]) });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      message: "Could not load account."
    });
  }
});

// SUBMIT VIP PAYMENT
app.post("/api/payments", auth, async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    const reference = String(req.body.reference || "").trim();

    if (!Object.prototype.hasOwnProperty.call(VIP_REWARDS, amount) ||
        !reference) {
      return res.status(400).json({
        message: "Select a valid VIP package and enter your reference."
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
    res.status(500).json({
      message: "Could not submit payment."
    });
  }
});

// MEMBER PAYMENT HISTORY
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
    res.status(500).json({
      message: "Could not load payments."
    });
  }
});

// DAILY CLAIM STATUS
app.get("/api/claims/status", auth, async (req, res) => {
  try {
    const userResult = await pool.query(
      `SELECT membership_status, membership_price,
              wallet_balance, total_earnings
       FROM users WHERE id = $1`,
      [req.user.id]
    );

    if (!userResult.rows[0]) {
      return res.status(404).json({
        message: "Account not found."
      });
    }

    const user = userResult.rows[0];
    const vipPrice = Number(user.membership_price || 0);
    const reward = VIP_REWARDS[vipPrice] || 0;

    const claimResult = await pool.query(
      `SELECT created_at FROM daily_claims
       WHERE user_id = $1
       ORDER BY created_at DESC LIMIT 1`,
      [req.user.id]
    );

    const poolResult = await pool.query(
      "SELECT available_balance FROM reward_pool WHERE id = 1"
    );

    const lastClaim = claimResult.rows[0] || null;
    let nextClaimAt = null;
    let canClaim = false;
    let message = "An approved VIP membership is required.";

    if (user.membership_status === "active" && reward > 0) {
      if (lastClaim) {
        const next = new Date(lastClaim.created_at).getTime() + 24 * 60 * 60 * 1000;
        nextClaimAt = new Date(next).toISOString();
        canClaim = Date.now() >= next;
        message = canClaim
          ? "Your daily claim is available."
          : "Your next claim will be available after 24 hours.";
      } else {
        canClaim = true;
        message = "Your first daily claim is available.";
      }
    }

    const availablePool = Number(
      poolResult.rows[0]?.available_balance || 0
    );

    if (canClaim && availablePool < reward) {
      canClaim = false;
      message = "Rewards are temporarily unavailable because the reward pool needs funding.";
    }

    res.json({
      membershipStatus: user.membership_status,
      vipPrice,
      reward,
      balance: Number(user.wallet_balance || 0),
      totalEarnings: Number(user.total_earnings || 0),
      lastClaimAt: lastClaim?.created_at || null,
      nextClaimAt,
      canClaim,
      rewardPoolAvailable: availablePool,
      message
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      message: "Could not load claim status."
    });
  }
});

// SUBMIT DAILY CLAIM
app.post("/api/claims", auth, async (req, res) => {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    // Lock the member row to prevent simultaneous claims
    const userResult = await client.query(
      `SELECT * FROM users WHERE id = $1 FOR UPDATE`,
      [req.user.id]
    );

    const user = userResult.rows[0];

    if (!user) {
      await client.query("ROLLBACK");
      return res.status(404).json({
        message: "Account not found."
      });
    }

    if (user.membership_status !== "active") {
      await client.query("ROLLBACK");
      return res.status(403).json({
        message: "Your VIP membership has not been approved."
      });
    }

    const vipPrice = Number(user.membership_price || 0);
    const reward = VIP_REWARDS[vipPrice];

    if (!reward) {
      await client.query("ROLLBACK");
      return res.status(400).json({
        message: "Your account does not have a valid VIP package."
      });
    }

    const previousClaim = await client.query(
      `SELECT created_at FROM daily_claims
       WHERE user_id = $1
       ORDER BY created_at DESC LIMIT 1`,
      [req.user.id]
    );

    if (previousClaim.rows[0]) {
      const lastTime = new Date(previousClaim.rows[0].created_at).getTime();
      const nextTime = lastTime + 24 * 60 * 60 * 1000;

      if (Date.now() < nextTime) {
        await client.query("ROLLBACK");
        return res.status(429).json({
          message: "You have already claimed. Please wait until your next 24-hour claim time.",
          nextClaimAt: new Date(nextTime).toISOString()
        });
      }
    }

    // Lock the reward pool before checking and deducting funds
    const poolResult = await client.query(
      `SELECT available_balance FROM reward_pool
       WHERE id = 1 FOR UPDATE`
    );

    const available = Number(
      poolResult.rows[0]?.available_balance || 0
    );

    if (available < reward) {
      await client.query("ROLLBACK");
      return res.status(409).json({
        message: "The reward pool does not currently have enough funds. Please try again later."
      });
    }

    await client.query(
      `UPDATE reward_pool
       SET available_balance = available_balance - $1,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = 1`,
      [reward]
    );

    const updatedUser = await client.query(
      `UPDATE users
       SET wallet_balance = wallet_balance + $1,
           total_earnings = total_earnings + $1
       WHERE id = $2
       RETURNING wallet_balance, total_earnings`,
      [reward, req.user.id]
    );

    const claim = await client.query(
      `INSERT INTO daily_claims
       (user_id, vip_price, reward_amount)
       VALUES ($1, $2, $3)
       RETURNING id, reward_amount, created_at`,
      [req.user.id, vipPrice, reward]
    );

    await client.query("COMMIT");

    res.json({
      message: "Daily reward credited successfully.",
      claim: claim.rows[0],
      balance: Number(updatedUser.rows[0].wallet_balance),
      totalEarnings: Number(updatedUser.rows[0].total_earnings)
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error(error);
    res.status(500).json({
      message: "Could not process your daily claim."
    });
  } finally {
    client.release();
  }
});

// MEMBER CLAIM HISTORY
app.get("/api/claims", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, vip_price, reward_amount, created_at
       FROM daily_claims
       WHERE user_id = $1
       ORDER BY created_at DESC`,
      [req.user.id]
    );

    res.json({ claims: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      message: "Could not load claim history."
    });
  }
});

// MODERATOR: ADD FUNDS TO REWARD POOL
app.post("/api/moderator/reward-pool/add", moderatorAuth, async (req, res) => {
  const amount = Number(req.body.amount);

  if (!Number.isSafeInteger(amount) || amount <= 0) {
    return res.status(400).json({
      message: "Enter a valid positive amount."
    });
  }

  try {
    const result = await pool.query(
      `UPDATE reward_pool
       SET available_balance = available_balance + $1,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = 1
       RETURNING available_balance`,
      [amount]
    );

    res.json({
      message: "Reward pool funded.",
      availableBalance: Number(result.rows[0].available_balance)
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      message: "Could not fund reward pool."
    });
  }
});

// MODERATOR: VIEW REWARD POOL
app.get("/api/moderator/reward-pool", moderatorAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT available_balance, updated_at FROM reward_pool WHERE id = 1"
    );

    res.json({
      rewardPool: {
        availableBalance: Number(result.rows[0].available_balance),
        updatedAt: result.rows[0].updated_at
      }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      message: "Could not load reward pool."
    });
  }
});

// MEMBER WITHDRAWAL REQUEST
app.post("/api/withdrawals", auth, async (req, res) => {
  const accountName = String(req.body.accountName || "").trim();
  const bankName = String(req.body.bankName || "").trim();
  const accountNumber = String(req.body.accountNumber || "").trim();
  const amount = Number(req.body.amount);

  if (!accountName || !bankName || !/^\d{10}$/.test(accountNumber)) {
    return res.status(400).json({
      message: "Enter a valid account name, bank and 10-digit account number."
    });
  }

  if (!Number.isSafeInteger(amount) || amount < 5000) {
    return res.status(400).json({
      message: "Minimum withdrawal request is ₦5,000."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const userResult = await client.query(
      "SELECT wallet_balance FROM users WHERE id = $1 FOR UPDATE",
      [req.user.id]
    );

    if (!userResult.rows[0]) {
      await client.query("ROLLBACK");
      return res.status(404).json({
        message: "Account not found."
      });
    }

    const balance = Number(userResult.rows[0].wallet_balance || 0);

    if (balance < amount) {
      await client.query("ROLLBACK");
      return res.status(400).json({
        message: "Insufficient wallet balance."
      });
    }

    await client.query(
      `UPDATE users
       SET wallet_balance = wallet_balance - $1
       WHERE id = $2`,
      [amount, req.user.id]
    );

    const result = await client.query(
      `INSERT INTO withdrawal_requests
       (user_id, account_name, bank_name, account_number, amount)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, amount, bank_name, account_number, status, created_at`,
      [req.user.id, accountName, bankName, accountNumber, amount]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Withdrawal request submitted for review.",
      withdrawal: result.rows[0],
      remainingBalance: balance - amount
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error(error);
    res.status(500).json({
      message: "Could not submit withdrawal request."
    });
  } finally {
    client.release();
  }
});

// MEMBER WITHDRAWAL HISTORY
app.get("/api/withdrawals", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, amount, bank_name, account_number,
              status, created_at, reviewed_at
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

// MODERATOR: PAYMENT REQUESTS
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
    res.status(500).json({
      message: "Could not load payment requests."
    });
  }
});

// MODERATOR: APPROVE OR REJECT PAYMENT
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
      if (!Object.prototype.hasOwnProperty.call(VIP_REWARDS, payment.amount)) {
        await client.query("ROLLBACK");
        return res.status(400).json({
          message: "This payment amount is not a valid VIP package."
        });
      }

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
    res.status(500).json({
      message: "Could not review payment."
    });
  } finally {
    client.release();
  }
});

// MODERATOR: WITHDRAWAL REQUESTS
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

// MODERATOR: MARK PAID OR REJECT AND REFUND
app.patch("/api/moderator/withdrawals/:id", moderatorAuth, async (req, res) => {
  const { status } = req.body;

  if (!["paid", "rejected"].includes(status)) {
    return res.status(400).json({
      message: "Status must be paid or rejected."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const result = await client.query(
      `UPDATE withdrawal_requests
       SET status = $1, reviewed_at = CURRENT_TIMESTAMP
       WHERE id = $2 AND status = 'pending'
       RETURNING *`,
      [status, req.params.id]
    );

    if (!result.rows[0]) {
      await client.query("ROLLBACK");
      return res.status(404).json({
        message: "Pending withdrawal request not found."
      });
    }

    const withdrawal = result.rows[0];

    // Rejected withdrawals return the reserved amount to the member
    if (status === "rejected") {
      await client.query(
        `UPDATE users
         SET wallet_balance = wallet_balance + $1
         WHERE id = $2`,
        [withdrawal.amount, withdrawal.user_id]
      );
    }

    await client.query("COMMIT");

    res.json({
      message: status === "paid"
        ? "Withdrawal marked paid. Confirm the transfer was actually sent."
        : "Withdrawal rejected and amount returned to member.",
      withdrawal
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error(error);
    res.status(500).json({
      message: "Could not review withdrawal request."
    });
  } finally {
    client.release();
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
