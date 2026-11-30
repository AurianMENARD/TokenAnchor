// Step 1 proof: in classic mode, a token copied from the victim's disk works for the attacker.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const { promisify } = require('node:util');
const execFile = promisify(require('node:child_process').execFile);
const app = require('./server');

const ATTACK = path.join(__dirname, '..', 'attack');

test('classic mode: stolen token is accepted from another client', async (t) => {
  const srv = app.listen(0, '127.0.0.1'); // port 0 = any free port
  await once(srv, 'listening');
  t.after(() => srv.close());
  const url = `http://127.0.0.1:${srv.address().port}`;
  const post = (route, body, token) => fetch(url + route, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token && { authorization: `Bearer ${token}` }) },
    body: JSON.stringify(body),
  });

  // Sanity checks: bad password and forged token are rejected.
  assert.equal((await post('/login', { user: 'alice', password: 'nope' })).status, 401);
  assert.equal((await post('/messages', { text: 'x' }, 'forged')).status, 401);

  // Victim logs in; we write the session file exactly like the Electron client does.
  const res = await post('/login', { user: 'alice', password: 'alice-pass' });
  assert.equal(res.status, 200);
  const { token } = await res.json();
  const appdata = fs.mkdtempSync(path.join(os.tmpdir(), 'ta-victim-'));
  fs.mkdirSync(path.join(appdata, 'TokenAnchor'));
  fs.writeFileSync(path.join(appdata, 'TokenAnchor', 'session.json'),
    JSON.stringify({ mode: 'classic', user: 'alice', token }));
  t.after(() => fs.rmSync(path.join(ATTACK, 'loot'), { recursive: true, force: true }));

  // Infostealer copies the file, attacker replays it. execFile rejects if exit code != 0.
  const env = { ...process.env, APPDATA: appdata, SERVER: url };
  await execFile(process.execPath, [path.join(ATTACK, 'steal.js')], { env });
  const { stdout } = await execFile(process.execPath, [path.join(ATTACK, 'replay.js')], { env });
  assert.match(stdout, /posted a message as alice/);

  // The server really recorded the attacker's message under alice's name.
  const msgs = await (await fetch(url + '/messages', { headers: { authorization: `Bearer ${token}` } })).json();
  assert.equal(msgs.at(-1).user, 'alice');
  assert.match(msgs.at(-1).text, /attacker/);
});
