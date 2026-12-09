# Secure Login App (Node.js + Express)

## Run
```
npm install
cp .env.example .env     # then paste a random SESSION_SECRET
npm start                # http://localhost:3000
```

## What protects what
| Requirement | Implementation |
|---|---|
| Hashed passwords | `bcryptjs`, cost 12, per-user salt; passwords capped at 72 chars (bcrypt limit) |
| Input validation | `express-validator` (username pattern, password strength, confirm match) |
| SQL injection | `better-sqlite3` prepared statements only, no string-built SQL |
| XSS | All output escaped with `esc()`; Helmet sets a strict CSP |
| Sessions | `express-session`, HttpOnly + SameSite=Strict cookie, 30 min expiry, session ID regenerated on login |
| Logout | POST `/logout` destroys the session and clears the cookie |
| CSRF | Per-session token checked on every POST |
| Brute force | `express-rate-limit`: 10 attempts / 15 min per IP on login and 2FA |
| User enumeration / timing | Same error message and a dummy bcrypt compare for unknown users |
| 2FA (optional) | TOTP via `otplib` + QR code; secret saved only after a valid first code |
| Secrets | `SESSION_SECRET` from `.env` (git-ignored) |

## Before going live
- Serve over HTTPS and set `NODE_ENV=production`.
- Replace the in-memory session store with a persistent one (Redis, SQLite store).
- Encrypt `totp_secret` at rest and add one-time backup codes.
- Run `npm audit` regularly.
