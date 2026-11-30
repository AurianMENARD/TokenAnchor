// TokenAnchor server.
// Step 1 = "classic" mode: a long-lived bearer token. VULNERABLE ON PURPOSE —
// whoever presents the token is trusted, from any machine.
const express = require('express');
const crypto = require('node:crypto');

const PORT = process.env.PORT ?? 3000;
const TOKEN_TTL_MS = 30 * 24 * 3600 * 1000; // 30 days, typical for desktop apps

// Demo users. Passwords are stored as scrypt hashes (salted, deliberately slow, built into Node).
const hashPassword = (password, salt) => crypto.scryptSync(password, salt, 32);
const users = new Map();
for (const [name, password] of [['alice', 'alice-pass'], ['bob', 'bob-pass']]) {
  const salt = crypto.randomBytes(16);
  users.set(name, { salt, hash: hashPassword(password, salt) });
}
// Used for unknown usernames, so a wrong user takes as long as a wrong password
// (otherwise response time reveals which usernames exist).
const DUMMY = { salt: crypto.randomBytes(16), hash: crypto.randomBytes(32) };

// In-memory storage: a restart logs everyone out. Fine for a demo.
const tokens = new Map(); // token -> { user, exp }
const messages = [];      // { user, text, at }

const app = express();
app.use(express.json());

app.post('/login', (req, res) => {
  const { user, password } = req.body ?? {};
  const u = users.get(user) ?? DUMMY;
  const ok = typeof password === 'string'
    && crypto.timingSafeEqual(hashPassword(password, u.salt), u.hash)
    && u !== DUMMY;
  if (!ok) return res.status(401).json({ error: 'bad credentials' });

  const token = crypto.randomBytes(32).toString('base64url'); // 256 random bits, unguessable
  tokens.set(token, { user, exp: Date.now() + TOKEN_TTL_MS });
  res.json({ token });
});

// Auth middleware: the server only checks that the token is known and not expired.
// It has no idea WHICH machine sent it — that is the flaw this project fixes.
function auth(req, res, next) {
  const token = req.get('authorization')?.replace(/^Bearer /, '');
  const session = tokens.get(token);
  if (!session || session.exp < Date.now()) return res.status(401).json({ error: 'invalid token' });
  req.user = session.user;
  req.token = token;
  next();
}

app.get('/messages', auth, (req, res) => res.json(messages.slice(-50)));

app.post('/messages', auth, (req, res) => {
  const text = req.body?.text;
  if (typeof text !== 'string' || !text.trim() || text.length > 500) {
    return res.status(400).json({ error: 'text must be 1-500 chars' });
  }
  messages.push({ user: req.user, text, at: Date.now() });
  res.status(201).json({ ok: true });
});

app.post('/logout', auth, (req, res) => {
  tokens.delete(req.token);
  res.json({ ok: true });
});

module.exports = app;

if (require.main === module) {
  // 127.0.0.1 = only reachable from this PC (no firewall prompt, nothing exposed on the network).
  app.listen(PORT, '127.0.0.1', () => console.log(`TokenAnchor server on http://127.0.0.1:${PORT}`));
}
