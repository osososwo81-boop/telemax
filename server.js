require("dotenv").config();
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const { pool, initDb } = require("./db");

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  console.error("JWT_SECRET must be at least 32 characters");
  process.exit(1);
}
const app = express();
app.disable("x-powered-by");
app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_ORIGIN || "http://localhost:5173" }));
app.use(express.json({ limit: "20kb" }));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20 });

function tokenFor(user) {
  return jwt.sign({ sub: String(user.id), username: user.username }, process.env.JWT_SECRET, { expiresIn: "7d" });
}
function auth(req, res, next) {
  const h = req.headers.authorization || "";
  try {
    if (!h.startsWith("Bearer ")) throw new Error();
    req.user = jwt.verify(h.slice(7), process.env.JWT_SECRET);
    next();
  } catch { res.status(401).json({ error: "Нужно войти в аккаунт." }); }
}
app.use(express.static("public"));app.get("/", (_req, res) => res.send("Telemax API is running"));
app.get("/api/health", async (_req, res) => {
  try { await pool.query("SELECT 1"); res.json({ ok: true, service: "Telemax API", database: "connected" }); }
  catch { res.status(503).json({ ok: false, database: "unavailable" }); }
});
app.get("/api/users/check/:username", async (req, res, next) => {
  const username = String(req.params.username || "").trim();
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return res.status(400).json({ available: false, error: "Имя: 3–20 символов, латинские буквы, цифры и _." });
  try {
    const r = await pool.query("SELECT 1 FROM users WHERE LOWER(username)=LOWER($1)", [username]);
    res.json({ available: r.rowCount === 0 });
  } catch (e) { next(e); }
});
app.post("/api/auth/register", authLimiter, async (req, res, next) => {
  const username = String(req.body.username || "").trim(), password = String(req.body.password || "");
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return res.status(400).json({ error: "Имя должно содержать 3–20 символов: латинские буквы, цифры или _." });
  if (password.length < 8 || password.length > 72) return res.status(400).json({ error: "Пароль должен содержать от 8 до 72 символов." });
  try {
    const hash = await bcrypt.hash(password, 12);
    const r = await pool.query("INSERT INTO users(username,password_hash) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING id,username", [username, hash]);
    if (!r.rowCount) return res.status(409).json({ error: "Имя уже занято." });
    const user = r.rows[0];
    res.status(201).json({ user, token: tokenFor(user) });
  } catch (e) { next(e); }
});
app.post("/api/auth/login", authLimiter, async (req, res, next) => {
  try {
    const r = await pool.query("SELECT id,username,password_hash FROM users WHERE LOWER(username)=LOWER($1)", [String(req.body.username || "").trim()]);
    const u = r.rows[0];
    if (!u || !(await bcrypt.compare(String(req.body.password || ""), u.password_hash))) return res.status(401).json({ error: "Неверное имя пользователя или пароль." });
    res.json({ user: { id: u.id, username: u.username }, token: tokenFor(u) });
  } catch (e) { next(e); }
});
app.get("/api/auth/me", auth, (req, res) => res.json({ id: req.user.sub, username: req.user.username }));
app.post("/api/messages/:username", auth, async (req, res, next) => {
  const body = String(req.body.body || "").trim();
  if (!body || body.length > 4000) return res.status(400).json({ error: "Сообщение должно содержать 1–4000 символов." });
  try {
    const r = await pool.query("SELECT id FROM users WHERE LOWER(username)=LOWER($1)", [String(req.params.username || "").trim()]);
    const recipient = r.rows[0];
    if (!recipient) return res.status(404).json({ error: "Пользователь не найден." });
    if (String(recipient.id) === String(req.user.sub)) return res.status(400).json({ error: "Нельзя отправить сообщение самому себе." });
    const m = await pool.query("INSERT INTO messages(sender_id,recipient_id,body) VALUES($1,$2,$3) RETURNING id,sender_id AS \"senderId\",recipient_id AS \"recipientId\",body,created_at AS \"createdAt\"", [req.user.sub, recipient.id, body]);
    res.status(201).json(m.rows[0]);
  } catch (e) { next(e); }
});
app.get("/api/messages/:username", auth, async (req, res, next) => {
  try {
    const r = await pool.query("SELECT id FROM users WHERE LOWER(username)=LOWER($1)", [String(req.params.username || "").trim()]);
    if (!r.rowCount) return res.status(404).json({ error: "Пользователь не найден." });
    const m = await pool.query("SELECT id,sender_id AS \"senderId\",recipient_id AS \"recipientId\",body,created_at AS \"createdAt\" FROM messages WHERE (sender_id=$1 AND recipient_id=$2) OR (sender_id=$2 AND recipient_id=$1) ORDER BY id DESC LIMIT 100", [req.user.sub, r.rows[0].id]);
    res.json(m.rows.reverse());
  } catch (e) { next(e); }
});
app.use((err, _req, res, _next) => { console.error(err); res.status(500).json({ error: "Внутренняя ошибка сервера." }); });
const port = Number(process.env.PORT || 3000);
initDb().then(() => app.listen(port, () => console.log("Telemax API listening on " + port))).catch(e => { console.error(e); process.exit(1); });\n
