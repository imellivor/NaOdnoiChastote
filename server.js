import express from "express";
import session from "express-session";
import connectPgSimple from "connect-pg-simple";
import pg from "pg";
import bcrypt from "bcryptjs";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const { Pool } = pg;

console.log("Private channel server starting...");
console.log("Server file:", import.meta.url);

// ==========================================
// 1. ПРОВЕРКА НАСТРОЕК
// ==========================================

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is required");
  process.exit(1);
}

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be at least 32 characters long");
  process.exit(1);
}

if (!process.env.INVITE_CODE || process.env.INVITE_CODE.length < 12) {
  console.error("INVITE_CODE must be at least 12 characters long");
  process.exit(1);
}

// ==========================================
// 2. ПОДКЛЮЧЕНИЕ К POSTGRESQL
// ==========================================

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl:
    process.env.DATABASE_SSL === "true"
      ? { rejectUnauthorized: false }
      : undefined,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

pool.on("error", (error) => {
  console.error("Unexpected PostgreSQL pool error:", error);
});

app.set("trust proxy", 1);

// ==========================================
// 3. ОСНОВНЫЕ MIDDLEWARE
// ==========================================

app.disable("x-powered-by");

app.use(
  helmet({
    contentSecurityPolicy: false
  })
);

app.use(
  express.json({
    limit: "20kb"
  })
);

app.use(
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 300,
    standardHeaders: "draft-7",
    legacyHeaders: false
  })
);

// ==========================================
// 4. НАСТРОЙКА СЕССИЙ
// ==========================================

const PgSession = connectPgSimple(session);

app.use(
  session({
    store: new PgSession({
      pool,
      tableName: "user_sessions",
      createTableIfMissing: true
    }),
    name: "channel.sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge: 14 * 24 * 60 * 60 * 1000,
      path: "/"
    }
  })
);

// ==========================================
// 5. ИНИЦИАЛИЗАЦИЯ БАЗЫ ДАННЫХ
// ==========================================

const PHRASE_KINDS = ["warm", "play", "magic"];

// Один раз переносит стартовые фразы из seed-phrases.json в базу.
// Автор стартовых фраз — самая первая зарегистрированная участница.
async function seedPhrasesIfNeeded() {
  const done = await pool.query(
    "SELECT 1 FROM channel_meta WHERE key = 'phrases_seeded'"
  );

  if (done.rowCount > 0) {
    return;
  }

  const owner = await pool.query(
    "SELECT id FROM channel_users ORDER BY id LIMIT 1"
  );

  if (!owner.rows[0]) {
    return;
  }

  let seed;

  try {
    seed = JSON.parse(
      fs.readFileSync(path.join(__dirname, "seed-phrases.json"), "utf8")
    );
  } catch (error) {
    console.log("seed-phrases.json не найден или повреждён, перенос пропущен");
    return;
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    let total = 0;

    for (const kind of PHRASE_KINDS) {
      for (const body of seed[kind] || []) {
        if (typeof body === "string" && body.trim()) {
          await client.query(
            "INSERT INTO channel_phrases (author_id, kind, body) VALUES ($1, $2, $3)",
            [owner.rows[0].id, kind, body.trim().slice(0, 600)]
          );
          total += 1;
        }
      }
    }

    await client.query(
      "INSERT INTO channel_meta (key, value) VALUES ('phrases_seeded', 'yes') ON CONFLICT (key) DO NOTHING"
    );

    await client.query("COMMIT");

    console.log("Стартовые фразы перенесены в базу:", total);
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Seed phrases error:", error);
  } finally {
    client.release();
  }
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS channel_users (
      id BIGSERIAL PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen TIMESTAMPTZ
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS channel_posts (
      id BIGSERIAL PRIMARY KEY,
      author_id BIGINT NOT NULL
        REFERENCES channel_users(id) ON DELETE CASCADE,
      body TEXT NOT NULL
        CHECK (char_length(body) BETWEEN 1 AND 1200),
      reply_to_id BIGINT
        REFERENCES channel_posts(id) ON DELETE SET NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS channel_posts_created_idx
    ON channel_posts(created_at DESC)
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS channel_posts_author_idx
    ON channel_posts(author_id)
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS channel_phrases (
      id BIGSERIAL PRIMARY KEY,
      author_id BIGINT NOT NULL
        REFERENCES channel_users(id) ON DELETE CASCADE,
      kind TEXT NOT NULL
        CHECK (kind IN ('warm', 'play', 'magic')),
      body TEXT NOT NULL
        CHECK (char_length(body) BETWEEN 1 AND 600),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS channel_phrases_kind_idx
    ON channel_phrases(kind, author_id)
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS channel_phrase_catches (
      user_id BIGINT NOT NULL
        REFERENCES channel_users(id) ON DELETE CASCADE,
      phrase_id BIGINT NOT NULL
        REFERENCES channel_phrases(id) ON DELETE CASCADE,
      caught_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (user_id, phrase_id)
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS channel_phrase_seen (
      user_id BIGINT NOT NULL
        REFERENCES channel_users(id) ON DELETE CASCADE,
      kind TEXT NOT NULL
        CHECK (kind IN ('warm', 'play', 'magic')),
      seen_id BIGINT NOT NULL DEFAULT 0,
      PRIMARY KEY (user_id, kind)
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS channel_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    )
  `);

  await pool.query(
    "ALTER TABLE channel_users ADD COLUMN IF NOT EXISTS tree_seen_id BIGINT"
  );

  await pool.query(`
    CREATE TABLE IF NOT EXISTS channel_whispers (
      id BIGSERIAL PRIMARY KEY,
      author_id BIGINT NOT NULL
        REFERENCES channel_users(id) ON DELETE CASCADE,
      body TEXT NOT NULL
        CHECK (char_length(body) BETWEEN 1 AND 500),
      quote TEXT
        CHECK (quote IS NULL OR char_length(quote) BETWEEN 1 AND 600),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(
    "ALTER TABLE channel_users ADD COLUMN IF NOT EXISTS whisper_seen_id BIGINT"
  );

  // Костёр: письма «выговориться». После сожжения текст стирается из базы
  // совсем (остаётся только отметка «сожжено», чтобы автор это видел).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS channel_fire_letters (
      id BIGSERIAL PRIMARY KEY,
      author_id BIGINT NOT NULL
        REFERENCES channel_users(id) ON DELETE CASCADE,
      body TEXT
        CHECK (body IS NULL OR char_length(body) BETWEEN 1 AND 2000),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      burned_at TIMESTAMPTZ,
      CHECK (
        (burned_at IS NULL AND body IS NOT NULL) OR
        (burned_at IS NOT NULL AND body IS NULL)
      )
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS channel_fire_letters_author_idx
    ON channel_fire_letters(author_id, id DESC)
  `);

  await pool.query(
    "ALTER TABLE channel_users ADD COLUMN IF NOT EXISTS fire_seen_id BIGINT"
  );

  // Один раз при обновлении: всё, что уже есть на дереве, считаем прочитанным.
  const seenInit = await pool.query(
    "SELECT 1 FROM channel_meta WHERE key = 'tree_seen_init'"
  );

  if (seenInit.rowCount === 0) {
    await pool.query(
      `UPDATE channel_users
       SET tree_seen_id = COALESCE((SELECT MAX(id) FROM channel_posts), 0)`
    );

    await pool.query(
      `INSERT INTO channel_meta (key, value) VALUES ('tree_seen_init', 'yes')
       ON CONFLICT (key) DO NOTHING`
    );
  }

  await seedPhrasesIfNeeded();

  // Один раз при обновлении: все послания, которые уже есть, не считаем «новыми».
  const seenPhrasesInit = await pool.query(
    "SELECT 1 FROM channel_meta WHERE key = 'phrase_seen_init'"
  );

  if (seenPhrasesInit.rowCount === 0) {
    await pool.query(`
      INSERT INTO channel_phrase_seen (user_id, kind, seen_id)
      SELECT u.id, k.kind,
             COALESCE((SELECT MAX(p.id) FROM channel_phrases p
                       WHERE p.kind = k.kind AND p.author_id <> u.id), 0)
      FROM channel_users u
      CROSS JOIN (VALUES ('warm'), ('play'), ('magic')) AS k(kind)
      ON CONFLICT (user_id, kind) DO NOTHING
    `);

    await pool.query(`
      INSERT INTO channel_meta (key, value) VALUES ('phrase_seen_init', 'yes')
      ON CONFLICT (key) DO NOTHING
    `);
  }

  // ============================================================
  // ВРЕМЕННО: СБРОС ПАРОЛЯ.
  // Работает, только если в переменных приложения заданы
  // RESET_USER (имя) и RESET_PASSWORD (новый пароль).
  // После входа эти две переменные нужно УДАЛИТЬ.
  // ============================================================
  console.log(
    "VERSION reset-v3 | RESET_USER задан:", Boolean(process.env.RESET_USER),
    "| RESET_PASSWORD задан:", Boolean(process.env.RESET_PASSWORD),
    "| длина пароля:", (process.env.RESET_PASSWORD || "").length
  );

  if (process.env.RESET_USER && process.env.RESET_PASSWORD) {
    if (process.env.RESET_PASSWORD.length < 10) {
      console.log("RESET_PASSWORD короче 10 символов, сброс пропущен");
    } else {
      const newHash = await bcrypt.hash(process.env.RESET_PASSWORD, 12);

      const reset = await pool.query(
        "UPDATE channel_users SET password_hash = $1 WHERE username = $2",
        [
          newHash,
          process.env.RESET_USER.trim().toLocaleLowerCase("ru-RU")
        ]
      );

      console.log("Password reset, rows updated:", reset.rowCount);
    }
  }

  console.log("Database initialized successfully");
}

// ==========================================
// 6. ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
// ==========================================

function safeUser(row) {
  return {
    id: Number(row.id),
    username: row.username,
    displayName: row.display_name
  };
}

function requireAuth(req, res, next) {
  if (!req.session?.user) {
    return res.status(401).json({
      error: "Сначала войди в тайный канал."
    });
  }

  next();
}

function regenerateSession(req, user) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((error) => {
      if (error) {
        return reject(error);
      }

      req.session.user = user;

      req.session.save((saveError) => {
        if (saveError) {
          return reject(saveError);
        }

        resolve();
      });
    });
  });
}

// ==========================================
// 7. ОГРАНИЧЕНИЕ ЗАПРОСОВ АВТОРИЗАЦИИ
// ==========================================

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 12,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

// ==========================================
// 8. ПРОВЕРКА РАБОТЫ СЕРВЕРА
// ==========================================

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      ok: true,
      status: "online"
    });
  } catch (error) {
    console.error("Health check error:", error);

    res.status(503).json({
      ok: false,
      status: "database unavailable"
    });
  }
});

// ==========================================
// 9. РЕГИСТРАЦИЯ
// ==========================================

app.post("/api/auth/register", authLimiter, async (req, res) => {
  const { username, password, inviteCode } = req.body || {};

  if (
    typeof inviteCode !== "string" ||
    inviteCode !== process.env.INVITE_CODE
  ) {
    return res.status(403).json({
      error: "Неверный код приглашения."
    });
  }

  if (typeof username !== "string") {
    return res.status(400).json({
      error: "Некорректное имя пользователя."
    });
  }

  const displayName = username.trim();

  if (!/^[\p{L}\p{N}_ -]{2,32}$/u.test(displayName)) {
    return res.status(400).json({
      error: "Имя должно содержать от 2 до 32 букв или цифр."
    });
  }

  if (
    typeof password !== "string" ||
    password.length < 10 ||
    password.length > 128
  ) {
    return res.status(400).json({
      error: "Пароль должен содержать от 10 до 128 символов."
    });
  }

  const client = await pool.connect();
  let transactionOpen = false;

  try {
    await client.query("BEGIN");
    transactionOpen = true;

    // Не допускаем одновременную регистрацию сверх лимита.
    await client.query("SELECT pg_advisory_xact_lock(781244)");

    const count = await client.query(
      "SELECT COUNT(*)::int AS n FROM channel_users"
    );

    if (count.rows[0].n >= 2) {
      await client.query("ROLLBACK");
      transactionOpen = false;

      return res.status(403).json({
        error: "В тайном канале уже созданы оба аккаунта."
      });
    }

    const normalized = displayName.toLocaleLowerCase("ru-RU");
    const hash = await bcrypt.hash(password, 12);

    const result = await client.query(
      `INSERT INTO channel_users
        (username, display_name, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, username, display_name`,
      [normalized, displayName, hash]
    );

    await client.query("COMMIT");
    transactionOpen = false;

    await seedPhrasesIfNeeded().catch((seedError) => {
      console.error("Seed after register error:", seedError);
    });

    const user = safeUser(result.rows[0]);

    await regenerateSession(req, user);

    res.status(201).json({
      user
    });
  } catch (error) {
    if (transactionOpen) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        console.error("Rollback error:", rollbackError);
      }
    }

    if (error.code === "23505") {
      return res.status(409).json({
        error: "Это имя уже занято. Выбери другое."
      });
    }

    console.error("Registration error:", error);

    res.status(500).json({
      error: "Не удалось создать аккаунт."
    });
  } finally {
    client.release();
  }
});

// ==========================================
// 10. ВХОД
// ==========================================

app.post("/api/auth/login", authLimiter, async (req, res) => {
  const { username, password } = req.body || {};

  if (
    typeof username !== "string" ||
    typeof password !== "string"
  ) {
    return res.status(400).json({
      error: "Введи имя и пароль."
    });
  }

  const normalized = username.trim().toLocaleLowerCase("ru-RU");

  const result = await pool.query(
    `SELECT id, username, display_name, password_hash
     FROM channel_users
     WHERE username = $1`,
    [normalized]
  );

  const row = result.rows[0];

  if (!row || !(await bcrypt.compare(password, row.password_hash))) {
    return res.status(401).json({
      error: "Неверное имя или пароль."
    });
  }

  const user = safeUser(row);

  await regenerateSession(req, user);

  await pool.query(
    "UPDATE channel_users SET last_seen = NOW() WHERE id = $1",
    [row.id]
  );

  res.json({
    user
  });
});

// ==========================================
// 11. ПРОВЕРКА АВТОРИЗАЦИИ
// ==========================================

app.get("/api/auth/me", (req, res) => {
  if (!req.session?.user) {
    return res.status(401).json({
      error: "Не выполнен вход."
    });
  }

  res.json({
    user: req.session.user
  });
});

// ==========================================
// 12. ВЫХОД
// ==========================================

app.post("/api/auth/logout", requireAuth, (req, res) => {
  req.session.destroy((error) => {
    if (error) {
      console.error("Logout error:", error);

      return res.status(500).json({
        error: "Не удалось завершить сеанс."
      });
    }

    res.clearCookie("channel.sid", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/"
    });

    res.json({
      ok: true
    });
  });
});

// ==========================================
// 12.1. СМЕНА ПАРОЛЯ (для вошедшей участницы)
// ==========================================
// Нужен действующий вход на сайте и код приглашения как подтверждение.

app.post(
  "/api/auth/change-password",
  authLimiter,
  requireAuth,
  async (req, res) => {
    const { newPassword, inviteCode } = req.body || {};

    if (
      typeof inviteCode !== "string" ||
      inviteCode !== process.env.INVITE_CODE
    ) {
      return res.status(403).json({
        error: "Неверный код приглашения."
      });
    }

    if (
      typeof newPassword !== "string" ||
      newPassword.length < 10 ||
      newPassword.length > 128
    ) {
      return res.status(400).json({
        error: "Пароль должен содержать от 10 до 128 символов."
      });
    }

    const hash = await bcrypt.hash(newPassword, 12);

    await pool.query(
      "UPDATE channel_users SET password_hash = $1 WHERE id = $2",
      [hash, req.session.user.id]
    );

    res.json({
      ok: true
    });
  }
);

// ==========================================
// 12.2. УДАЛЕНИЕ СВОЕГО АККАУНТА
// ==========================================
// Нужны: действующий вход, имя аккаунта для подтверждения и код приглашения.
// Послания этого аккаунта на дереве тоже удаляются (ON DELETE CASCADE).

app.post(
  "/api/auth/delete-account",
  authLimiter,
  requireAuth,
  async (req, res) => {
    const { confirmName, inviteCode } = req.body || {};

    if (
      typeof inviteCode !== "string" ||
      inviteCode !== process.env.INVITE_CODE
    ) {
      return res.status(403).json({
        error: "Неверный код приглашения."
      });
    }

    const found = await pool.query(
      "SELECT display_name FROM channel_users WHERE id = $1",
      [req.session.user.id]
    );

    const row = found.rows[0];

    if (
      !row ||
      typeof confirmName !== "string" ||
      confirmName.trim().toLocaleLowerCase("ru-RU") !==
        row.display_name.toLocaleLowerCase("ru-RU")
    ) {
      return res.status(400).json({
        error: "Имя не совпадает с именем этого аккаунта."
      });
    }

    await pool.query("DELETE FROM channel_users WHERE id = $1", [
      req.session.user.id
    ]);

    req.session.destroy(() => {
      res.clearCookie("channel.sid", {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        path: "/"
      });

      res.json({
        ok: true
      });
    });
  }
);

// ==========================================
// 12.3. ФРАЗЫ ДЛЯ КНОПОК «ПОЙМАТЬ …»
// ==========================================
// Каждая участница пишет свои фразы. Кнопки показывают фразы другой.

// Счётчики по одному виду посланий: сколько написано для меня, сколько
// я уже поймала и сколько новых появилось с тех пор, как я заглядывала.
async function phraseStats(userId, kind) {
  const r = await pool.query(
    `SELECT COUNT(*)::int AS total,
            COUNT(c.phrase_id)::int AS caught,
            (COUNT(*) FILTER (WHERE p.id > COALESCE(s.seen_id, 0)))::int AS fresh
     FROM channel_phrases p
     LEFT JOIN channel_phrase_catches c
       ON c.phrase_id = p.id AND c.user_id = $1
     LEFT JOIN channel_phrase_seen s
       ON s.user_id = $1 AND s.kind = p.kind
     WHERE p.author_id <> $1 AND p.kind = $2`,
    [userId, kind]
  );

  return r.rows[0];
}

// Случайная фраза другой участницы. Сначала те, что ещё не попадались.
app.get("/api/phrases/random", requireAuth, async (req, res) => {
  const kind = String(req.query.kind || "");

  if (!PHRASE_KINDS.includes(kind)) {
    return res.status(400).json({
      error: "Неизвестный вид послания."
    });
  }

  const userId = req.session.user.id;
  const exclude = Number(req.query.exclude);
  const excludeId = Number.isSafeInteger(exclude) && exclude > 0 ? exclude : null;

  // 1) ещё не пойманные
  let result = await pool.query(
    `SELECT p.id, p.body, p.author_id FROM channel_phrases p
     WHERE p.author_id <> $1 AND p.kind = $2
       AND ($3::bigint IS NULL OR p.id <> $3::bigint)
       AND NOT EXISTS (
         SELECT 1 FROM channel_phrase_catches c
         WHERE c.user_id = $1 AND c.phrase_id = p.id
       )
     ORDER BY random() LIMIT 1`,
    [userId, kind, excludeId]
  );

  // 2) все пойманы: любая, кроме только что показанной
  if (!result.rows[0]) {
    result = await pool.query(
      `SELECT p.id, p.body, p.author_id FROM channel_phrases p
       WHERE p.author_id <> $1 AND p.kind = $2
         AND ($3::bigint IS NULL OR p.id <> $3::bigint)
       ORDER BY random() LIMIT 1`,
      [userId, kind, excludeId]
    );
  }

  // 3) осталась только та самая — показываем её же
  if (!result.rows[0] && excludeId) {
    result = await pool.query(
      `SELECT p.id, p.body, p.author_id FROM channel_phrases p
       WHERE p.author_id <> $1 AND p.kind = $2
       ORDER BY random() LIMIT 1`,
      [userId, kind]
    );
  }

  const row = result.rows[0];

  if (!row) {
    return res.json({
      phrase: null,
      stats: await phraseStats(userId, kind)
    });
  }

  // Отмечаем как пойманную (если раньше не попадалась).
  const inserted = await pool.query(
    `INSERT INTO channel_phrase_catches (user_id, phrase_id)
     VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING phrase_id`,
    [userId, row.id]
  );

  // Нажала на кнопку — значит, посмотрела список: новые больше не «новые».
  await pool.query(
    `INSERT INTO channel_phrase_seen (user_id, kind, seen_id)
     VALUES ($1, $2, COALESCE(
       (SELECT MAX(id) FROM channel_phrases WHERE kind = $2 AND author_id <> $1), 0))
     ON CONFLICT (user_id, kind) DO UPDATE
       SET seen_id = GREATEST(channel_phrase_seen.seen_id, EXCLUDED.seen_id)`,
    [userId, kind]
  );

  // Порядковый номер послания среди посланий автора в этом блоке.
  const num = await pool.query(
    `SELECT COUNT(*)::int AS n FROM channel_phrases
     WHERE author_id = $1 AND kind = $2 AND id <= $3`,
    [row.author_id, kind, row.id]
  );

  res.json({
    phrase: {
      id: Number(row.id),
      text: row.body,
      number: num.rows[0].n,
      isNew: inserted.rowCount > 0
    },
    stats: await phraseStats(userId, kind)
  });
});

// Мои фразы (то, что я написала для другой).
app.get("/api/phrases/mine", requireAuth, async (req, res) => {
  const result = await pool.query(
    `SELECT id, kind, body FROM channel_phrases
     WHERE author_id = $1
     ORDER BY id DESC`,
    [req.session.user.id]
  );

  res.json({
    phrases: result.rows.map((row) => ({
      id: Number(row.id),
      kind: row.kind,
      text: row.body
    }))
  });
});

// Добавить фразу.
app.post("/api/phrases", requireAuth, async (req, res) => {
  const { kind, text } = req.body || {};

  if (!PHRASE_KINDS.includes(kind)) {
    return res.status(400).json({
      error: "Неизвестный вид послания."
    });
  }

  if (
    typeof text !== "string" ||
    !text.trim() ||
    text.trim().length > 600
  ) {
    return res.status(400).json({
      error: "Послание должно быть от 1 до 600 символов."
    });
  }

  const count = await pool.query(
    "SELECT COUNT(*)::int AS n FROM channel_phrases WHERE author_id = $1",
    [req.session.user.id]
  );

  if (count.rows[0].n >= 500) {
    return res.status(403).json({
      error: "Слишком много посланий. Удали старые, чтобы добавить новые."
    });
  }

  const result = await pool.query(
    `INSERT INTO channel_phrases (author_id, kind, body)
     VALUES ($1, $2, $3)
     RETURNING id`,
    [req.session.user.id, kind, text.trim()]
  );

  res.status(201).json({
    id: Number(result.rows[0].id)
  });
});

// Удалить свою фразу.
app.delete("/api/phrases/:id", requireAuth, async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isSafeInteger(id) || id <= 0) {
    return res.status(400).json({
      error: "Некорректный номер послания."
    });
  }

  const result = await pool.query(
    "DELETE FROM channel_phrases WHERE id = $1 AND author_id = $2",
    [id, req.session.user.id]
  );

  if (result.rowCount === 0) {
    return res.status(404).json({
      error: "Послание не найдено."
    });
  }

  res.json({
    ok: true
  });
});

// ==========================================
// 13. ПОЛУЧЕНИЕ ПОСЛАНИЙ
// ==========================================

app.get("/api/posts", requireAuth, async (_req, res) => {
  const result = await pool.query(`
    SELECT
      p.id,
      p.author_id,
      u.display_name AS author_name,
      p.body,
      p.created_at,
      parent.body AS reply_to_text
    FROM channel_posts p
    JOIN channel_users u
      ON u.id = p.author_id
    LEFT JOIN channel_posts parent
      ON parent.id = p.reply_to_id
    ORDER BY p.created_at ASC, p.id ASC
  `);

  res.json({
    posts: result.rows.map((row) => ({
      id: Number(row.id),
      authorId: Number(row.author_id),
      authorName: row.author_name,
      text: row.body,
      createdAt: row.created_at,
      replyToText: row.reply_to_text
    }))
  });
});

// ==========================================
// 14. СОЗДАНИЕ ПОСЛАНИЯ
// ==========================================

app.post("/api/posts", requireAuth, async (req, res) => {
  const { text, replyToId } = req.body || {};

  if (
    typeof text !== "string" ||
    !text.trim() ||
    text.trim().length > 1200
  ) {
    return res.status(400).json({
      error: "Послание должно быть от 1 до 1200 символов."
    });
  }

  let replyId = null;

  if (replyToId != null) {
    replyId = Number(replyToId);

    if (!Number.isSafeInteger(replyId) || replyId <= 0) {
      return res.status(400).json({
        error: "Некорректная ссылка на послание."
      });
    }
  }

  try {
    const result = await pool.query(
      `INSERT INTO channel_posts
        (author_id, body, reply_to_id)
       VALUES ($1, $2, $3)
       RETURNING id, created_at`,
      [
        req.session.user.id,
        text.trim(),
        replyId
      ]
    );

    res.status(201).json({
      id: Number(result.rows[0].id),
      createdAt: result.rows[0].created_at
    });
  } catch (error) {
    if (error.code === "23503") {
      return res.status(404).json({
        error: "Исходное послание не найдено."
      });
    }

    throw error;
  }
});

// Отметить, что записи на дереве прочитаны до номера upTo.
app.post("/api/posts/seen", requireAuth, async (req, res) => {
  const upTo = Number(req.body?.upTo);

  if (!Number.isSafeInteger(upTo) || upTo < 0) {
    return res.status(400).json({
      error: "Некорректный номер записи."
    });
  }

  await pool.query(
    `UPDATE channel_users
     SET tree_seen_id = GREATEST(
       COALESCE(tree_seen_id, 0),
       LEAST($2::bigint, (SELECT COALESCE(MAX(id), 0) FROM channel_posts))
     )
     WHERE id = $1`,
    [req.session.user.id, upTo]
  );

  res.json({
    ok: true
  });
});

// ==========================================
// 14.1. ШЁПОТ ВЕТРА (лёгкая переписка)
// ==========================================

// Последние 200 шёпотов, от старых к новым.
app.get("/api/whispers", requireAuth, async (_req, res) => {
  const result = await pool.query(`
    SELECT w.id, w.author_id, u.display_name AS author_name,
           w.body, w.quote, w.created_at
    FROM channel_whispers w
    JOIN channel_users u ON u.id = w.author_id
    ORDER BY w.id DESC
    LIMIT 200
  `);

  res.json({
    whispers: result.rows.reverse().map((row) => ({
      id: Number(row.id),
      authorId: Number(row.author_id),
      authorName: row.author_name,
      text: row.body,
      quote: row.quote,
      createdAt: row.created_at
    }))
  });
});

// Шепнуть. quote необязателен: послание, на которое отвечаешь.
app.post("/api/whispers", requireAuth, async (req, res) => {
  const { text, quote } = req.body || {};

  if (
    typeof text !== "string" ||
    !text.trim() ||
    text.trim().length > 500
  ) {
    return res.status(400).json({
      error: "Шёпот должен быть от 1 до 500 символов."
    });
  }

  const cleanQuote =
    typeof quote === "string" && quote.trim()
      ? quote.trim().slice(0, 600)
      : null;

  const result = await pool.query(
    `INSERT INTO channel_whispers (author_id, body, quote)
     VALUES ($1, $2, $3)
     RETURNING id, created_at`,
    [req.session.user.id, text.trim(), cleanQuote]
  );

  res.status(201).json({
    id: Number(result.rows[0].id),
    createdAt: result.rows[0].created_at
  });
});

// Отметить, что шёпоты прочитаны до номера upTo.
app.post("/api/whispers/seen", requireAuth, async (req, res) => {
  const upTo = Number(req.body?.upTo);

  if (!Number.isSafeInteger(upTo) || upTo < 0) {
    return res.status(400).json({
      error: "Некорректный номер."
    });
  }

  await pool.query(
    `UPDATE channel_users
     SET whisper_seen_id = GREATEST(
       COALESCE(whisper_seen_id, 0),
       LEAST($2::bigint, (SELECT COALESCE(MAX(id), 0) FROM channel_whispers))
     )
     WHERE id = $1`,
    [req.session.user.id, upTo]
  );

  res.json({
    ok: true
  });
});

// Удалить свой шёпот.
app.delete("/api/whispers/:id", requireAuth, async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isSafeInteger(id) || id <= 0) {
    return res.status(400).json({
      error: "Некорректный номер."
    });
  }

  const result = await pool.query(
    "DELETE FROM channel_whispers WHERE id = $1 AND author_id = $2",
    [id, req.session.user.id]
  );

  if (result.rowCount === 0) {
    return res.status(404).json({
      error: "Шёпот не найден."
    });
  }

  res.json({
    ok: true
  });
});

// ==========================================
// 14.2. КОСТЁР (выговориться и сжечь)
// ==========================================
// Автор не может удалить своё письмо. Сжечь может только вторая участница,
// и тогда текст стирается из базы навсегда.

// Мои письма: пока не сожжены, вижу текст; сожжённые показываются без текста.
app.get("/api/fire/mine", requireAuth, async (req, res) => {
  const result = await pool.query(
    `SELECT id, body, created_at, burned_at
     FROM channel_fire_letters
     WHERE author_id = $1
     ORDER BY id DESC
     LIMIT 100`,
    [req.session.user.id]
  );

  res.json({
    letters: result.rows.map((row) => ({
      id: Number(row.id),
      text: row.burned_at ? null : row.body,
      burned: Boolean(row.burned_at),
      createdAt: row.created_at
    }))
  });
});

// Письма для меня: запечатанные, без текста.
app.get("/api/fire/incoming", requireAuth, async (req, res) => {
  const result = await pool.query(
    `SELECT id, created_at
     FROM channel_fire_letters
     WHERE author_id <> $1 AND burned_at IS NULL
     ORDER BY id DESC
     LIMIT 100`,
    [req.session.user.id]
  );

  res.json({
    letters: result.rows.map((row) => ({
      id: Number(row.id),
      createdAt: row.created_at
    }))
  });
});

// Бросить письмо в костёр.
app.post("/api/fire", requireAuth, async (req, res) => {
  const { text } = req.body || {};

  if (
    typeof text !== "string" ||
    !text.trim() ||
    text.trim().length > 2000
  ) {
    return res.status(400).json({
      error: "Письмо должно быть от 1 до 2000 символов."
    });
  }

  const result = await pool.query(
    `INSERT INTO channel_fire_letters (author_id, body)
     VALUES ($1, $2)
     RETURNING id, created_at`,
    [req.session.user.id, text.trim()]
  );

  res.status(201).json({
    id: Number(result.rows[0].id),
    createdAt: result.rows[0].created_at
  });
});

// Отметить, что письма для меня просмотрены (гасит значок).
app.post("/api/fire/seen", requireAuth, async (req, res) => {
  const upTo = Number(req.body?.upTo);

  if (!Number.isSafeInteger(upTo) || upTo < 0) {
    return res.status(400).json({
      error: "Некорректный номер."
    });
  }

  await pool.query(
    `UPDATE channel_users
     SET fire_seen_id = GREATEST(
       COALESCE(fire_seen_id, 0),
       LEAST($2::bigint, (SELECT COALESCE(MAX(id), 0) FROM channel_fire_letters))
     )
     WHERE id = $1`,
    [req.session.user.id, upTo]
  );

  res.json({
    ok: true
  });
});

// Прочитать чужое письмо (только если оно ещё не сожжено и не моё).
app.get("/api/fire/:id", requireAuth, async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isSafeInteger(id) || id <= 0) {
    return res.status(400).json({
      error: "Некорректный номер письма."
    });
  }

  const result = await pool.query(
    `SELECT id, body FROM channel_fire_letters
     WHERE id = $1 AND author_id <> $2 AND burned_at IS NULL`,
    [id, req.session.user.id]
  );

  const row = result.rows[0];

  if (!row) {
    return res.status(404).json({
      error: "Письмо не найдено."
    });
  }

  res.json({
    id: Number(row.id),
    text: row.body
  });
});

// Сжечь чужое письмо: текст стирается навсегда.
app.post("/api/fire/:id/burn", requireAuth, async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isSafeInteger(id) || id <= 0) {
    return res.status(400).json({
      error: "Некорректный номер письма."
    });
  }

  const result = await pool.query(
    `UPDATE channel_fire_letters
     SET body = NULL, burned_at = NOW()
     WHERE id = $1 AND author_id <> $2 AND burned_at IS NULL`,
    [id, req.session.user.id]
  );

  if (result.rowCount === 0) {
    return res.status(404).json({
      error: "Письмо не найдено или уже сожжено."
    });
  }

  res.json({
    ok: true
  });
});

// ==========================================
// 15. ОБНОВЛЕНИЕ ПРИСУТСТВИЯ
// ==========================================

app.post("/api/presence/heartbeat", requireAuth, async (req, res) => {
  await pool.query(
    "UPDATE channel_users SET last_seen = NOW() WHERE id = $1",
    [req.session.user.id]
  );

  res.json({
    ok: true
  });
});

// ==========================================
// 16. ПОЛУЧЕНИЕ СТАТУСА ПРИСУТСТВИЯ
// ==========================================

app.get("/api/presence", requireAuth, async (req, res) => {
  const unread = await pool.query(
    `SELECT COUNT(*)::int AS n
     FROM channel_posts p
     WHERE p.author_id <> $1
       AND p.id > COALESCE(
         (SELECT tree_seen_id FROM channel_users WHERE id = $1), 0
       )`,
    [req.session.user.id]
  );

  const catchRows = await pool.query(
    `SELECT p.kind,
            COUNT(*)::int AS total,
            COUNT(c.phrase_id)::int AS caught,
            (COUNT(*) FILTER (WHERE p.id > COALESCE(s.seen_id, 0)))::int AS fresh
     FROM channel_phrases p
     LEFT JOIN channel_phrase_catches c
       ON c.phrase_id = p.id AND c.user_id = $1
     LEFT JOIN channel_phrase_seen s
       ON s.user_id = $1 AND s.kind = p.kind
     WHERE p.author_id <> $1
     GROUP BY p.kind`,
    [req.session.user.id]
  );

  const catches = { warm: { total: 0, caught: 0, fresh: 0 }, play: { total: 0, caught: 0, fresh: 0 }, magic: { total: 0, caught: 0, fresh: 0 } };

  for (const row of catchRows.rows) {
    catches[row.kind] = { total: row.total, caught: row.caught, fresh: row.fresh };
  }

  const unreadWhispers = await pool.query(
    `SELECT COUNT(*)::int AS n
     FROM channel_whispers w
     WHERE w.author_id <> $1
       AND w.id > COALESCE(
         (SELECT whisper_seen_id FROM channel_users WHERE id = $1), 0
       )`,
    [req.session.user.id]
  );

  const unreadFire = await pool.query(
    `SELECT COUNT(*)::int AS n
     FROM channel_fire_letters f
     WHERE f.author_id <> $1
       AND f.burned_at IS NULL
       AND f.id > COALESCE(
         (SELECT fire_seen_id FROM channel_users WHERE id = $1), 0
       )`,
    [req.session.user.id]
  );

  const result = await pool.query(`
    SELECT
      id,
      display_name,
      last_seen,
      (
        last_seen > NOW() - INTERVAL '75 seconds'
      ) AS online
    FROM channel_users
    ORDER BY id
  `);

  res.json({
    unreadPosts: unread.rows[0].n,
    unreadWhispers: unreadWhispers.rows[0].n,
    unreadFire: unreadFire.rows[0].n,
    catches,
    users: result.rows.map((row) => ({
      id: Number(row.id),
      displayName: row.display_name,
      lastSeen: row.last_seen,
      online: Boolean(row.online)
    }))
  });
});

// ==========================================
// 17. РАЗДАЧА СТАТИЧЕСКИХ ФАЙЛОВ
// ==========================================

app.use(
  express.static(path.join(__dirname, "public"), {
    extensions: ["html"],
    index: "index.html",
    setHeaders: (res) => {
      // Браузер каждый раз проверяет, нет ли новой версии файла.
      res.setHeader("Cache-Control", "no-cache");
    }
  })
);

// ==========================================
// 18. ОБРАБОТКА НЕСУЩЕСТВУЮЩИХ СТРАНИЦ
// ==========================================

// Express 5: используем app.use(), а не app.get("*").

app.use((req, res) => {
  res.status(404).send("Страница не найдена.");
});

// ==========================================
// 19. ГЛОБАЛЬНАЯ ОБРАБОТКА ОШИБОК
// ==========================================

app.use((error, req, res, next) => {
  console.error("Application error:", error);

  if (res.headersSent) {
    return next(error);
  }

  if (error.type === "entity.parse.failed") {
    return res.status(400).json({
      error: "Некорректный формат JSON."
    });
  }

  if (error.type === "entity.too.large") {
    return res.status(413).json({
      error: "Размер запроса слишком большой."
    });
  }

  const status = Number(error.status || error.statusCode);

  if (status >= 400 && status < 500) {
    return res.status(status).json({
      error: "Некорректный запрос."
    });
  }

  res.status(500).json({
    error: "Внутренняя ошибка сервера."
  });
});

// ==========================================
// 20. ЗАПУСК СЕРВЕРА
// ==========================================

const port = Number(process.env.PORT || 8080);

async function startServer() {
  try {
    await initDb();

    const server = app.listen(port, "0.0.0.0", () => {
      console.log("----------------------------------");
      console.log("Private channel is running");
      console.log(`Port: ${port}`);
      console.log("Database: connected");
      console.log("Express: ready");
      console.log("----------------------------------");
    });

    server.on("error", (error) => {
      console.error("HTTP server error:", error);
      process.exit(1);
    });
  } catch (error) {
    console.error("Server startup error:", error);

    await pool.end().catch(() => {});

    process.exit(1);
  }
}

startServer();
