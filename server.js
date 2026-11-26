require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProd = process.env.NODE_ENV === "production";
const DATA_DIR = path.join(__dirname, "data");
const UPLOAD_DIR = path.join(__dirname, "uploads");
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET is missing or too short. Set a random secret of at least 32 characters in .env.");
  process.exit(1);
}
if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12) {
  console.error("Set ADMIN_EMAIL and ADMIN_PASSWORD (at least 12 characters) in .env.");
  process.exit(1);
}

const db = new Database(path.join(DATA_DIR, "pixelbro.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS posts (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 type TEXT NOT NULL CHECK(type IN ('news','guide')),
 title TEXT NOT NULL,
 game TEXT NOT NULL DEFAULT 'Игры',
 summary TEXT NOT NULL,
 body TEXT NOT NULL,
 image TEXT,
 author_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS saved_posts (
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
 PRIMARY KEY(user_id, post_id)
);
CREATE TABLE IF NOT EXISTS comments (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 body TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS page_views (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 path TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const adminEmail = process.env.ADMIN_EMAIL.trim().toLowerCase();
const existingAdmin = db.prepare("SELECT id FROM users WHERE email = ?").get(adminEmail);
if (!existingAdmin) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')")
    .run("Administrator", adminEmail, hash);
  console.log("Initial admin account created from environment variables.");
}

const seedCount = db.prepare("SELECT COUNT(*) AS n FROM posts").get().n;
if (!seedCount) {
  const seed = db.prepare("INSERT INTO posts(type,title,game,summary,body) VALUES(?,?,?,?,?)");
  seed.run("guide", "Первые шаги в Minecraft Survival", "Minecraft",
    "План для старта: ресурсы, инструменты, еда и безопасное убежище.",
    "Начни с дерева и базовых инструментов. Добудь камень, найди еду и подготовь безопасное место для ночлега. Сделай факелы и освети убежище. Перед исследованием дальних мест бери еду и запасные инструменты.");
  seed.run("guide", "Как безопасно оптимизировать слабый ПК", "PC Gaming",
    "Несколько базовых настроек для более стабильной работы игр.",
    "Закрой ненужные приложения. Проверь свободное место на системном диске и загрузку ресурсов в диспетчере задач. Уменьши дальность прорисовки и эффекты в игре. Не устанавливай сомнительные программы-ускорители.");
  seed.run("news", "Добро пожаловать на PIXELBRO", "Игры",
    "Портал для новостей, гайдов и игровых идей.",
    "Это стартовая публикация PIXELBRO. Здесь будут появляться материалы о Minecraft, Roblox, играх и настройке компьютеров.");
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "200kb" }));
app.use(express.urlencoded({ extended: false, limit: "200kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA_DIR }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: isProd,
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
}));
app.use(express.static(path.join(__dirname, "public")));
app.use("/uploads", express.static(UPLOAD_DIR, { fallthrough: false, maxAge: "7d" }));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: "draft-7", legacyHeaders: false });
const writeLimiter = rateLimit({ windowMs: 60 * 1000, limit: 20, standardHeaders: "draft-7", legacyHeaders: false });

function cleanText(value, max) {
  if (typeof value !== "string") return "";
  return value.trim().slice(0, max);
}
function publicUser(row) {
  return row ? { id: row.id, name: row.name, email: row.email, role: row.role, createdAt: row.created_at } : null;
}
function requireAuth(req, res, next) {
  const user = req.session.userId && db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
  if (!user) return res.status(401).json({ error: "Сначала войди в аккаунт." });
  req.user = user; next();
}
function requireAdmin(req, res, next) {
  requireAuth(req, res, () => {
    if (req.user.role !== "admin") return res.status(403).json({ error: "Недостаточно прав." });
    next();
  });
}
function postDto(p) {
  return { id:p.id, type:p.type, title:p.title, game:p.game, summary:p.summary, body:p.body,
    image:p.image, author:p.author_name || "PIXELBRO", createdAt:p.created_at };
}
const postSelect = `SELECT p.*, u.name AS author_name FROM posts p LEFT JOIN users u ON u.id=p.author_id`;

app.get("/api/health", (req,res) => res.json({ ok:true, app:"PIXELBRO", version:"3.0" }));
app.get("/api/me", (req,res) => {
  const u = req.session.userId ? db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId) : null;
  res.json({ user: publicUser(u) });
});
app.post("/api/register", authLimiter, async (req,res) => {
  const name = cleanText(req.body.name, 24);
  const email = cleanText(req.body.email, 160).toLowerCase();
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (name.length < 2) return res.status(400).json({ error:"Имя должно содержать минимум 2 символа." });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error:"Проверь адрес электронной почты." });
  if (password.length < 8 || password.length > 128) return res.status(400).json({ error:"Пароль должен содержать от 8 до 128 символов." });
  if (db.prepare("SELECT id FROM users WHERE email=?").get(email)) return res.status(409).json({ error:"Такая почта уже зарегистрирована." });
  const hash = await bcrypt.hash(password, 12);
  const info = db.prepare("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)").run(name,email,hash);
  req.session.userId = info.lastInsertRowid;
  res.status(201).json({ user: publicUser(db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid)) });
});
app.post("/api/login", authLimiter, async (req,res) => {
  const email = cleanText(req.body.email,160).toLowerCase();
  const password = typeof req.body.password === "string" ? req.body.password : "";
  const user = db.prepare("SELECT * FROM users WHERE email=?").get(email);
  if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({ error:"Неверная почта или пароль." });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error:"Не удалось создать сессию." });
    req.session.userId = user.id;
    res.json({ user: publicUser(user) });
  });
});
app.post("/api/logout", (req,res) => req.session.destroy(() => {
  res.clearCookie("connect.sid"); res.json({ ok:true });
}));

app.get("/api/posts", (req,res) => {
  const type = req.query.type;
  const q = cleanText(req.query.q,100);
  let sql = postSelect, params = [];
  const where = [];
  if (type === "news" || type === "guide") { where.push("p.type=?"); params.push(type); }
  if (q) { where.push("(p.title LIKE ? OR p.summary LIKE ? OR p.game LIKE ?)"); params.push(`%${q}%`,`%${q}%`,`%${q}%`); }
  if (where.length) sql += " WHERE " + where.join(" AND ");
  sql += " ORDER BY p.id DESC LIMIT 100";
  res.json({ posts: db.prepare(sql).all(...params).map(postDto) });
});
app.get("/api/posts/:id", (req,res) => {
  const p = db.prepare(postSelect+" WHERE p.id=?").get(Number(req.params.id));
  if (!p) return res.status(404).json({ error:"Материал не найден." });
  res.json({ post:postDto(p), comments:db.prepare(`SELECT c.id,c.body,c.created_at,u.name FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? ORDER BY c.id DESC LIMIT 100`).all(p.id) });
});
app.get("/api/me/saved", requireAuth, (req,res) => {
  const rows = db.prepare(postSelect+" JOIN saved_posts s ON s.post_id=p.id WHERE s.user_id=? ORDER BY s.rowid DESC").all(req.user.id);
  res.json({ posts:rows.map(postDto) });
});
app.post("/api/posts/:id/save", requireAuth, writeLimiter, (req,res) => {
  const id = Number(req.params.id);
  if (!db.prepare("SELECT id FROM posts WHERE id=?").get(id)) return res.status(404).json({error:"Материал не найден."});
  const exists = db.prepare("SELECT 1 FROM saved_posts WHERE user_id=? AND post_id=?").get(req.user.id,id);
  if (exists) db.prepare("DELETE FROM saved_posts WHERE user_id=? AND post_id=?").run(req.user.id,id);
  else db.prepare("INSERT INTO saved_posts(user_id,post_id) VALUES(?,?)").run(req.user.id,id);
  res.json({ saved:!exists });
});
app.post("/api/posts/:id/comments", requireAuth, writeLimiter, (req,res) => {
  const id = Number(req.params.id), body = cleanText(req.body.body,1000);
  if (!db.prepare("SELECT id FROM posts WHERE id=?").get(id)) return res.status(404).json({error:"Материал не найден."});
  if (body.length < 2) return res.status(400).json({error:"Комментарий слишком короткий."});
  const info = db.prepare("INSERT INTO comments(post_id,user_id,body) VALUES(?,?,?)").run(id,req.user.id,body);
  res.status(201).json({ comment:{id:info.lastInsertRowid,body,name:req.user.name,created_at:new Date().toISOString()} });
});

const storage = multer.diskStorage({
  destination:(req,file,cb)=>cb(null,UPLOAD_DIR),
  filename:(req,file,cb)=>cb(null,Date.now()+"-"+Math.random().toString(36).slice(2,10)+path.extname(file.originalname).toLowerCase())
});
const upload = multer({
  storage,
  limits:{fileSize:2*1024*1024},
  fileFilter:(req,file,cb)=>cb(null,["image/jpeg","image/png","image/webp","image/gif"].includes(file.mimetype))
});
app.get("/api/admin/stats", requireAdmin, (req,res) => {
  res.json({
    users:db.prepare("SELECT COUNT(*) n FROM users").get().n,
    posts:db.prepare("SELECT COUNT(*) n FROM posts").get().n,
    comments:db.prepare("SELECT COUNT(*) n FROM comments").get().n,
    views:db.prepare("SELECT COUNT(*) n FROM page_views").get().n
  });
});
app.post("/api/admin/posts", requireAdmin, writeLimiter, upload.single("image"), (req,res) => {
  const type = req.body.type === "news" ? "news" : "guide";
  const title = cleanText(req.body.title,100), game = cleanText(req.body.game,40) || "Игры";
  const summary = cleanText(req.body.summary,220), body = cleanText(req.body.body,12000);
  if (title.length < 4 || summary.length < 8 || body.length < 10) {
    if (req.file) fs.unlinkSync(req.file.path);
    return res.status(400).json({error:"Заполни заголовок, описание и текст публикации."});
  }
  const image = req.file ? "/uploads/"+req.file.filename : null;
  const info = db.prepare("INSERT INTO posts(type,title,game,summary,body,image,author_id) VALUES(?,?,?,?,?,?,?)")
    .run(type,title,game,summary,body,image,req.user.id);
  const p = db.prepare(postSelect+" WHERE p.id=?").get(info.lastInsertRowid);
  res.status(201).json({post:postDto(p)});
});
app.delete("/api/admin/posts/:id", requireAdmin, (req,res) => {
  const id = Number(req.params.id), p = db.prepare("SELECT image FROM posts WHERE id=?").get(id);
  if (!p) return res.status(404).json({error:"Материал не найден."});
  db.prepare("DELETE FROM posts WHERE id=?").run(id);
  if (p.image) { const file = path.join(__dirname,p.image.replace(/^\\//,"")); if (file.startsWith(UPLOAD_DIR) && fs.existsSync(file)) fs.unlinkSync(file); }
  res.json({ok:true});
});
app.get("/api/admin/users", requireAdmin, (req,res) => {
  res.json({users:db.prepare("SELECT id,name,email,role,created_at FROM users ORDER BY id DESC LIMIT 200").all()});
});
app.get("/api/admin/export", requireAdmin, (req,res) => {
  const posts = db.prepare("SELECT id,type,title,game,summary,body,image,created_at FROM posts ORDER BY id").all();
  res.setHeader("Content-Disposition",'attachment; filename="pixelbro-export.json"');
  res.json({exportedAt:new Date().toISOString(),posts});
});

// Simple aggregate page-view counter. It stores route names, not visitor IP addresses.
app.use((req,res,next) => {
  if (req.method === "GET" && !req.path.startsWith("/api") && !req.path.startsWith("/uploads") && req.path !== "/favicon.ico") {
    db.prepare("INSERT INTO page_views(path) VALUES(?)").run(req.path.slice(0,160));
  }
  next();
});
app.use((err,req,res,next) => {
  console.error(err);
  if (err instanceof multer.MulterError) return res.status(400).json({error:err.code==="LIMIT_FILE_SIZE"?"Изображение должно быть не больше 2 МБ.":"Ошибка загрузки изображения."});
  res.status(500).json({error:"Внутренняя ошибка сервера."});
});
app.listen(PORT, () => console.log(`PIXELBRO running at http://localhost:${PORT}`));
