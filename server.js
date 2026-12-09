require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { body, validationResult } = require('express-validator');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const { authenticator } = require('otplib');
const QRCode = require('qrcode');

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error('Set SESSION_SECRET (32+ chars) in .env - see .env.example');
  process.exit(1);
}
const PROD = process.env.NODE_ENV === 'production';
const COST = 12; // bcrypt work factor

// ---------- Database (every query is parameterised -> no SQL injection) ----------
const db = new Database('users.db');
db.exec(`CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  totp_secret TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP)`);
const q = {
  byName: db.prepare('SELECT * FROM users WHERE username = ?'),
  byId: db.prepare('SELECT * FROM users WHERE id = ?'),
  insert: db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)'),
  setTotp: db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?'),
};
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', COST); // equalises timing for unknown users

// ---------- HTML helpers (all dynamic output is escaped) ----------
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const tok = (req) => `<input type="hidden" name="_csrf" value="${req.session.csrf}">`;
const errs = (l) => (l.length ? `<ul class="err">${l.map((e) => `<li>${esc(e)}</li>`).join('')}</ul>` : '');
const page = (title, inner) => `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>
:root{--bg:#f5f7f8;--card:#fff;--ink:#14212b;--mute:#5b6b77;--line:#d5dde2;--acc:#0b6e69;--err:#b3261e}
@media(prefers-color-scheme:dark){:root{--bg:#0f171d;--card:#17222a;--ink:#e8eef2;--mute:#9aaab5;--line:#2c3b46;--acc:#4fc3bb;--err:#ff8a80}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{width:min(26rem,92vw);background:var(--card);border:1px solid var(--line);border-radius:10px;padding:2rem}
h1{font-size:1.5rem;margin:0 0 1rem}label{display:block;margin:.9rem 0 0;font-weight:600;font-size:.9rem}
input{width:100%;margin-top:.3rem;padding:.6rem;border:1px solid var(--line);border-radius:6px;background:transparent;color:inherit;font:inherit}
button,.btn{display:inline-block;margin-top:1.2rem;padding:.6rem 1.1rem;border:0;border-radius:6px;background:var(--acc);color:var(--bg);font:inherit;font-weight:600;cursor:pointer;text-decoration:none}
button.alt{background:transparent;color:var(--ink);border:1px solid var(--line)}
:focus-visible{outline:3px solid var(--acc);outline-offset:2px}
.err{color:var(--err);padding-left:1.1rem}.ok{color:var(--acc)}.mute{color:var(--mute);font-size:.9rem}code{word-break:break-all}img{display:block;margin:1rem auto;background:#fff}
</style></head><body><main>${inner}</main></body></html>`;

const registerForm = (req, e = []) => page('Create account', `<h1>Create account</h1>${errs(e)}
<form method="post" action="/register" autocomplete="off">${tok(req)}
<label>Username<input name="username" required minlength="3" maxlength="20" autocomplete="username"></label>
<label>Password<input type="password" name="password" required minlength="10" maxlength="72" autocomplete="new-password"></label>
<label>Confirm password<input type="password" name="confirm" required autocomplete="new-password"></label>
<button>Create account</button></form><p class="mute">Already registered? <a href="/login">Log in</a></p>`);

const loginForm = (req, e = [], note = '') => page('Log in', `<h1>Log in</h1>${note}${errs(e)}
<form method="post" action="/login">${tok(req)}
<label>Username<input name="username" required maxlength="20" autocomplete="username"></label>
<label>Password<input type="password" name="password" required maxlength="72" autocomplete="current-password"></label>
<button>Log in</button></form><p class="mute">New here? <a href="/register">Create an account</a></p>`);

const totpForm = (req, e = []) => page('Two-factor code', `<h1>Two-factor code</h1>${errs(e)}
<form method="post" action="/2fa">${tok(req)}
<label>6-digit code from your authenticator app<input name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" required autocomplete="one-time-code"></label>
<button>Verify</button></form>`);

// ---------- App + security middleware ----------
const app = express();
app.disable('x-powered-by');
if (PROD) app.set('trust proxy', 1);
app.use(helmet()); // CSP, HSTS, X-Content-Type-Options, frame protection, etc.
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
app.use(session({
  name: 'sid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict', secure: PROD, maxAge: 30 * 60 * 1000 },
  // NOTE: default MemoryStore is for development only; use a persistent store in production.
}));

// CSRF: per-session token, required on every POST
app.use((req, res, next) => {
  if (!req.session.csrf) req.session.csrf = crypto.randomBytes(32).toString('hex');
  if (req.method === 'POST') {
    const a = Buffer.from(String(req.body._csrf || ''));
    const b = Buffer.from(req.session.csrf);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(403).send(page('Blocked', '<p class="err">Invalid or expired form. Go back, reload and try again.</p>'));
    }
  }
  next();
});

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false,
  message: 'Too many attempts. Try again in 15 minutes.' });
const requireAuth = (req, res, next) => (req.session.userId ? next() : res.redirect('/login'));
const startSession = (req, res, next, data, to) => req.session.regenerate((err) => { // new ID prevents session fixation
  if (err) return next(err);
  Object.assign(req.session, data);
  req.session.save(() => res.redirect(to));
});

// ---------- Registration ----------
const registerRules = [
  body('username').trim().toLowerCase().matches(/^[a-z0-9_]{3,20}$/).withMessage('Username must be 3-20 characters: letters, numbers, underscore.'),
  body('password').isLength({ min: 10, max: 72 }).withMessage('Password must be 10-72 characters.')
    .custom((p) => /[a-z]/.test(p) && /[A-Z]/.test(p) && /\d/.test(p)).withMessage('Password needs an uppercase letter, a lowercase letter and a number.'),
  body('confirm').custom((v, { req }) => v === req.body.password).withMessage('Passwords do not match.'),
];

app.get('/', (req, res) => res.redirect(req.session.userId ? '/dashboard' : '/login'));
app.get('/register', (req, res) => res.send(registerForm(req)));
app.post('/register', registerRules, async (req, res) => {
  const result = validationResult(req);
  if (!result.isEmpty()) return res.status(400).send(registerForm(req, result.array().map((e) => e.msg)));
  try {
    q.insert.run(req.body.username, await bcrypt.hash(req.body.password, COST));
    res.redirect('/login?registered=1');
  } catch (e) {
    if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(400).send(registerForm(req, ['That username is taken.']));
    throw e;
  }
});

// ---------- Login / 2FA step / logout ----------
app.get('/login', (req, res) => res.send(loginForm(req, [], req.query.registered ? '<p class="ok">Account created. Log in below.</p>' : '')));
app.post('/login', authLimiter, async (req, res, next) => {
  const username = String(req.body.username || '').trim().toLowerCase().slice(0, 20);
  const password = String(req.body.password || '').slice(0, 72);
  const user = q.byName.get(username);
  const match = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);
  if (!user || !match) return res.status(401).send(loginForm(req, ['Invalid username or password.'])); // same message for both cases
  if (user.totp_secret) return startSession(req, res, next, { pending2fa: user.id, pendingAt: Date.now() }, '/2fa');
  startSession(req, res, next, { userId: user.id }, '/dashboard');
});

app.get('/2fa', (req, res) => (req.session.pending2fa ? res.send(totpForm(req)) : res.redirect('/login')));
app.post('/2fa', authLimiter, (req, res, next) => {
  const id = req.session.pending2fa;
  if (!id || Date.now() - req.session.pendingAt > 5 * 60 * 1000) return res.redirect('/login');
  const user = q.byId.get(id);
  const code = String(req.body.code || '').replace(/\s/g, '');
  if (!user || !/^\d{6}$/.test(code) || !authenticator.check(code, user.totp_secret)) {
    return res.status(401).send(totpForm(req, ['Invalid code.']));
  }
  startSession(req, res, next, { userId: id }, '/dashboard');
});

app.post('/logout', (req, res, next) => req.session.destroy((err) => {
  if (err) return next(err);
  res.clearCookie('sid');
  res.redirect('/login');
}));

// ---------- Protected pages ----------
app.get('/dashboard', requireAuth, (req, res) => {
  const u = q.byId.get(req.session.userId);
  const twofa = u.totp_secret
    ? `<form method="post" action="/2fa/disable">${tok(req)}<label>Confirm password to turn off 2FA<input type="password" name="password" required maxlength="72" autocomplete="current-password"></label><button class="alt">Disable 2FA</button></form>`
    : '<a class="btn" href="/2fa/setup">Enable 2FA</a>';
  res.send(page('Dashboard', `<h1>Welcome, ${esc(u.username)}</h1>
<p>Two-factor authentication is <b>${u.totp_secret ? 'on' : 'off'}</b>.</p>${twofa}
<form method="post" action="/logout">${tok(req)}<button class="alt">Log out</button></form>`));
});

app.get('/2fa/setup', requireAuth, async (req, res) => {
  const u = q.byId.get(req.session.userId);
  if (u.totp_secret) return res.redirect('/dashboard');
  req.session.tmpSecret = req.session.tmpSecret || authenticator.generateSecret();
  const qr = await QRCode.toDataURL(authenticator.keyuri(u.username, 'SecureLogin', req.session.tmpSecret));
  res.send(page('Set up 2FA', `<h1>Set up 2FA</h1>
<p>Scan this QR code with Google Authenticator, Authy or a similar app, then enter the code it shows.</p>
<img src="${qr}" alt="2FA QR code" width="200" height="200">
<p class="mute">Can't scan? Enter this key: <code>${esc(req.session.tmpSecret)}</code></p>
<form method="post" action="/2fa/setup">${tok(req)}<label>6-digit code<input name="code" inputmode="numeric" required autocomplete="one-time-code"></label><button>Turn on 2FA</button></form>`));
});
app.post('/2fa/setup', requireAuth, (req, res) => {
  const secret = req.session.tmpSecret;
  const code = String(req.body.code || '').replace(/\s/g, '');
  if (!secret || !/^\d{6}$/.test(code) || !authenticator.check(code, secret)) return res.redirect('/2fa/setup');
  q.setTotp.run(secret, req.session.userId); // only saved after the user proves their app works
  delete req.session.tmpSecret;
  res.redirect('/dashboard');
});
app.post('/2fa/disable', requireAuth, authLimiter, async (req, res) => {
  const u = q.byId.get(req.session.userId);
  if (await bcrypt.compare(String(req.body.password || '').slice(0, 72), u.password_hash)) q.setTotp.run(null, u.id);
  res.redirect('/dashboard');
});

// ---------- Errors (never leak stack traces) ----------
app.use((req, res) => res.status(404).send(page('Not found', '<h1>Page not found</h1><a href="/">Home</a>')));
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  console.error(err);
  res.status(500).send(page('Error', '<p class="err">Something went wrong. Try again.</p>'));
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Running on http://localhost:${port}`));
