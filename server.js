import express from "express";
import session from "express-session";
import connectPgSimple from "connect-pg-simple";
import pg from "pg";
import bcrypt from "bcryptjs";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const { Pool } = pg;
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "true" ? { rejectUnauthorized: false } : undefined,
  max: 5,
  idleTimeoutMillis: 30000
});

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is required");
  process.exit(1);
}
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be set and at least 32 characters long");
  process.exit(1);
}
if (!process.env.INVITE_CODE || process.env.INVITE_CODE.length < 12) {
  console.error("INVITE_CODE must be set and at least 12 characters long");
  process.exit(1);
}

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: "draft-7", legacyHeaders: false }));

const PgSession = connectPgSimple(session);
app.use(session({
  store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
  name: "channel.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 14 * 24 * 60 * 60 * 1000
  }
}));

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS channel_users (
      id BIGSERIAL PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS channel_posts (
      id BIGSERIAL PRIMARY KEY,
      author_id BIGINT NOT NULL REFERENCES channel_users(id) ON DELETE CASCADE,
      body TEXT NOT NULL CHECK (char_length(body) BETWEEN 1 AND 1200),
      reply_to_id BIGINT REFERENCES channel_posts(id) ON DELETE SET NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS channel_posts_created_idx ON channel_posts(created_at DESC);
  `);
}

function safeUser(row) {
  return { id: Number(row.id), username: row.username, displayName: row.display_name };
}
function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "Сначала войди в закрытый канал." });
  next();
}
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: "draft-7", legacyHeaders: false });

app.get("/api/health", async (_req, res) => {
  try { await pool.query("SELECT 1"); res.json({ ok: true }); }
  catch { res.status(503).json({ ok: false }); }
});

app.post("/api/auth/register", authLimiter, async (req, res) => {
  const { username, password, inviteCode } = req.body || {};
  if (typeof inviteCode !== "string" || inviteCode !== process.env.INVITE_CODE)
    return res.status(403).json({ error: "Неверный код приглашения." });
  if (typeof username !== "string" || !/^[\p{L}\p{N}_ -]{2,32}$/u.test(username.trim()))
    return res.status(400).json({ error: "Имя должно содержать от 2 до 32 букв или цифр." });
  if (typeof password !== "string" || password.length < 10 || password.length > 128)
    return res.status(400).json({ error: "Пароль должен содержать от 10 до 128 символов." });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(781244)");
    const count = await client.query("SELECT COUNT(*)::int AS n FROM channel_users");
    if (count.rows[0].n >= 2) {
      await client.query("ROLLBACK");
      return res.status(403).json({ error: "В закрытом канале уже созданы оба аккаунта." });
    }
    const normalized = username.trim().toLocaleLowerCase("ru-RU");
    const hash = await bcrypt.hash(password, 12);
    const result = await client.query(
      "INSERT INTO channel_users(username, display_name, password_hash) VALUES($1,$2,$3) RETURNING id, username, display_name",
      [normalized, username.trim(), hash]
    );
    await client.query("COMMIT");
    req.session.user = safeUser(result.rows[0]);
    res.status(201).json({ user: req.session.user });
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") return res.status(409).json({ error: "Это имя уже занято. Выбери другое." });
    console.error(error);
    res.status(500).json({ error: "Не удалось создать аккаунт." });
  } finally { client.release(); }
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string")
    return res.status(400).json({ error: "Введи имя и пароль." });
  const result = await pool.query(
    "SELECT id, username, display_name, password_hash FROM channel_users WHERE username=$1",
    [username.trim().toLocaleLowerCase("ru-RU")]
  );
  const row = result.rows[0];
  if (!row || !(await bcrypt.compare(password, row.password_hash)))
    return res.status(401).json({ error: "Неверное имя или пароль." });
  req.session.user = safeUser(row);
  await pool.query("UPDATE channel_users SET last_seen=NOW() WHERE id=$1", [row.id]);
  res.json({ user: req.session.user });
});

app.get("/api/auth/me", (req, res) => {
  if (!req.session.user) return res.status(401).json({ error: "Не выполнен вход." });
  res.json({ user: req.session.user });
});

app.post("/api/auth/logout", requireAuth, (req, res) => {
  req.session.destroy(() => res.clearCookie("channel.sid").json({ ok: true }));
});

app.get("/api/posts", requireAuth, async (_req, res) => {
  const result = await pool.query(`
    SELECT p.id, p.author_id, u.display_name AS author_name, p.body, p.created_at,
           parent.body AS reply_to_text
    FROM channel_posts p
    JOIN channel_users u ON u.id=p.author_id
    LEFT JOIN channel_posts parent ON parent.id=p.reply_to_id
    ORDER BY p.created_at ASC, p.id ASC
  `);
  res.json({ posts: result.rows.map(r => ({
    id: Number(r.id), authorId: Number(r.author_id), authorName: r.author_name,
    text: r.body, createdAt: r.created_at, replyToText: r.reply_to_text
  })) });
});

app.post("/api/posts", requireAuth, async (req, res) => {
  const { text, replyToId } = req.body || {};
  if (typeof text !== "string" || !text.trim() || text.trim().length > 1200)
    return res.status(400).json({ error: "Послание должно быть от 1 до 1200 символов." });
  if (replyToId != null && (!Number.isInteger(Number(replyToId)) || Number(replyToId) <= 0))
    return res.status(400).json({ error: "Некорректная ссылка на послание." });
  try {
    const result = await pool.query(
      "INSERT INTO channel_posts(author_id, body, reply_to_id) VALUES($1,$2,$3) RETURNING id, created_at",
      [req.session.user.id, text.trim(), replyToId || null]
    );
    res.status(201).json({ id: Number(result.rows[0].id), createdAt: result.rows[0].created_at });
  } catch (error) {
    if (error.code === "23503") return res.status(404).json({ error: "Исходное послание не найдено." });
    throw error;
  }
});

app.post("/api/presence/heartbeat", requireAuth, async (req, res) => {
  await pool.query("UPDATE channel_users SET last_seen=NOW() WHERE id=$1", [req.session.user.id]);
  res.json({ ok: true });
});
app.get("/api/presence", requireAuth, async (_req, res) => {
  const result = await pool.query(
    "SELECT id, display_name, last_seen, (last_seen > NOW() - INTERVAL '75 seconds') AS online FROM channel_users ORDER BY id"
  );
  res.json({ users: result.rows.map(r => ({
    id: Number(r.id), displayName: r.display_name, lastSeen: r.last_seen, online: !!r.online
  })) });
});

app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));
app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

const port = Number(process.env.PORT || 8080);
await initDb();
app.listen(port, "0.0.0.0", () => console.log(`Private channel listening on ${port}`));
