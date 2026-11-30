// TokenAnchor server. Two modes, chosen by the client at login:
//  - classic:   long-lived bearer token. VULNERABLE ON PURPOSE — whoever presents the token
//               is trusted, from any machine.
//  - protected: short-lived access token (JWT). To get a new one, the client must sign a fresh
//               server challenge with its device key, registered at login.
const express = require('express');
const crypto = require('node:crypto');
const { SignJWT, jwtVerify, importJWK } = require('jose');

const PORT = process.env.PORT ?? 3000;
const CLASSIC_TTL_MS = 30 * 24 * 3600 * 1000;           // 30 days, typical for desktop apps
const ACCESS_TTL = Number(process.env.ACCESS_TTL ?? 300); // seconds (5 min); tests shorten it
const NONCE_TTL_MS = 60_000;                            // a challenge must be answered within 60 s
const PROOF_TYP = 'tokenanchor-proof+jwt';
// HMAC key that signs our access tokens. Only the server knows it, so only it can mint tokens.
// Regenerated at each start (in-memory demo: a restart logs everyone out anyway).
const SERVER_SECRET = crypto.randomBytes(32);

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

// In-memory storage. Fine for a demo.
const tokens = new Map();   // classic:   token -> { user, exp }
const sessions = new Map(); // protected: sid -> { user, jwk }  (jwk = device PUBLIC key)
const nonces = new Map();   // nonce -> expiry time
const messages = [];        // { user, text, at }

const app = express();
app.use(express.json());

// A challenge: random, single-use, short-lived. Signing it proves the key is held NOW.
app.get('/challenge', (req, res) => {
  const now = Date.now();
  for (const [n, exp] of nonces) if (exp < now) nonces.delete(n); // ponytail: O(n) sweep per call; use a TTL store if traffic grows
  const nonce = crypto.randomBytes(32).toString('base64url');
  nonces.set(nonce, now + NONCE_TTL_MS);
  res.json({ nonce });
});

// Checks a device proof: valid ES256 signature by `jwk`, expected purpose, and a known,
// unexpired nonce. The nonce is deleted on use, so a captured proof can never be replayed.
// `purpose` stops a proof made for one endpoint from being reused on another.
async function verifyProof(proof, jwk, purpose) {
  const { payload } = await jwtVerify(proof, await importJWK(jwk, 'ES256'), { algorithms: ['ES256'], typ: PROOF_TYP });
  if (payload.purpose !== purpose) throw new Error('wrong purpose');
  const exp = nonces.get(payload.nonce);
  nonces.delete(payload.nonce);
  if (!exp || exp < Date.now()) throw new Error('unknown or expired nonce');
  return payload;
}

const issueAccessToken = (user, sid) => new SignJWT({ sid })
  .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
  .setSubject(user)
  .setIssuedAt()
  .setExpirationTime(Math.floor(Date.now() / 1000) + ACCESS_TTL)
  .sign(SERVER_SECRET);

app.post('/login', async (req, res) => {
  const { user, password, publicKey, proof } = req.body ?? {};
  const u = users.get(user) ?? DUMMY;
  const ok = typeof password === 'string'
    && crypto.timingSafeEqual(hashPassword(password, u.salt), u.hash)
    && u !== DUMMY;
  if (!ok) return res.status(401).json({ error: 'bad credentials' });

  if (!publicKey) { // classic mode
    const token = crypto.randomBytes(32).toString('base64url'); // 256 random bits, unguessable
    tokens.set(token, { user, exp: Date.now() + CLASSIC_TTL_MS });
    return res.json({ token });
  }

  // Protected mode: register the device public key, but only after the client proved it
  // holds the matching private key (it signed a challenge we issued).
  const { kty, crv, x, y, d } = publicKey;
  if (kty !== 'EC' || crv !== 'P-256' || d !== undefined) return res.status(400).json({ error: 'expected a P-256 public key' });
  const jwk = { kty, crv, x, y };
  try {
    await verifyProof(proof, jwk, 'login');
  } catch {
    return res.status(401).json({ error: 'invalid proof' });
  }
  const sid = crypto.randomUUID(); // session id: NOT a secret, useless without the device key
  sessions.set(sid, { user, jwk });
  res.json({ sid, token: await issueAccessToken(user, sid) });
});

app.post('/refresh', async (req, res) => {
  const { sid, proof } = req.body ?? {};
  const session = sessions.get(sid);
  try {
    if (!session) throw new Error('unknown session');
    const payload = await verifyProof(proof, session.jwk, 'refresh');
    if (payload.sid !== sid) throw new Error('proof for another session');
  } catch {
    return res.status(401).json({ error: 'invalid proof' });
  }
  res.json({ token: await issueAccessToken(session.user, sid) });
});

// Auth middleware. Classic tokens are random strings without dots; protected ones are JWTs.
async function auth(req, res, next) {
  const token = req.get('authorization')?.replace(/^Bearer /, '') ?? '';
  if (token.includes('.')) {
    try {
      // algorithms pinned to HS256: the token cannot choose its own algorithm ("alg confusion" attack).
      const { payload } = await jwtVerify(token, SERVER_SECRET, { algorithms: ['HS256'], typ: 'at+jwt' });
      if (!sessions.has(payload.sid)) throw new Error('session revoked');
      req.user = payload.sub;
      req.sid = payload.sid;
    } catch {
      return res.status(401).json({ error: 'invalid or expired token' });
    }
    return next();
  }
  // Classic: the server only checks the token is known. It has no idea WHICH machine sent it.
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
  if (req.sid) sessions.delete(req.sid); // also kills every access token of that session
  else tokens.delete(req.token);
  res.json({ ok: true });
});

module.exports = app;

if (require.main === module) {
  // 127.0.0.1 = only reachable from this PC (no firewall prompt, nothing exposed on the network).
  app.listen(PORT, '127.0.0.1', () => console.log(`TokenAnchor server on http://127.0.0.1:${PORT} (access token TTL ${ACCESS_TTL}s)`));
}
