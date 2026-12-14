// Proofs for steps 1 and 2.
process.env.ACCESS_TTL = '1'; // protected-mode tokens live 1 s here, so tests don't wait 5 min

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const { promisify } = require('node:util');
const execFile = promisify(require('node:child_process').execFile);
const app = require('./server');
const { softwareKey, tpmKey, makeProof } = require('../client/keystore');

const ATTACK = path.join(__dirname, '..', 'attack');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tmp = (prefix) => fs.mkdtempSync(path.join(os.tmpdir(), prefix));

let srv, url;
before(async () => {
  srv = app.listen(0, '127.0.0.1'); // port 0 = any free port
  await once(srv, 'listening');
  url = `http://127.0.0.1:${srv.address().port}`;
});
after(() => {
  srv.close();
  fs.rmSync(path.join(ATTACK, 'loot'), { recursive: true, force: true });
});

const call = (method, route, body, token) => fetch(url + route, {
  method,
  headers: { 'content-type': 'application/json', ...(token && { authorization: `Bearer ${token}` }) },
  body: body && JSON.stringify(body),
});
const nonce = async () => (await (await call('GET', '/challenge')).json()).nonce;

async function protectedLogin(key) {
  const proof = makeProof(key, { purpose: 'login', nonce: await nonce() });
  const res = await call('POST', '/login', { user: 'alice', password: 'alice-pass', publicKey: key.publicJwk, proof });
  assert.equal(res.status, 200);
  return res.json(); // { sid, token }
}

const refreshProof = async (key, sid) => makeProof(key, { purpose: 'refresh', sid, nonce: await nonce() });

// Writes the victim's files like the Electron client does, then runs the stealer and the
// attacker client. Returns the attacker's exit code and output.
async function stealAndReplay(session, deviceKeyFile) {
  const appdata = tmp('ta-victim-');
  fs.mkdirSync(path.join(appdata, 'TokenAnchor'));
  fs.writeFileSync(path.join(appdata, 'TokenAnchor', 'session.json'), JSON.stringify(session));
  if (deviceKeyFile) fs.copyFileSync(deviceKeyFile, path.join(appdata, 'TokenAnchor', 'device-key.json'));
  const env = { ...process.env, APPDATA: appdata, SERVER: url };
  await execFile(process.execPath, [path.join(ATTACK, 'steal.js')], { env });
  try {
    const { stdout } = await execFile(process.execPath, [path.join(ATTACK, 'replay.js')], { env });
    return { code: 0, stdout };
  } catch (e) {
    return { code: e.code, stdout: e.stdout };
  }
}

test('step 1 - classic mode: stolen token is accepted from another client', async () => {
  assert.equal((await call('POST', '/login', { user: 'alice', password: 'nope' })).status, 401);
  assert.equal((await call('POST', '/messages', { text: 'x' }, 'forged')).status, 401);

  const res = await call('POST', '/login', { user: 'alice', password: 'alice-pass' });
  const { token } = await res.json();
  const attack = await stealAndReplay({ mode: 'classic', user: 'alice', token });
  assert.equal(attack.code, 0, attack.stdout);
  assert.match(attack.stdout, /posted a message as alice/);
});

test('step 2 - protected mode: legit client refreshes after expiry', async () => {
  const key = softwareKey(path.join(tmp('ta-key-'), 'k.json'));
  const { sid, token } = await protectedLogin(key);
  assert.equal((await call('GET', '/messages', null, token)).status, 200);

  await sleep(2100);
  assert.equal((await call('GET', '/messages', null, token)).status, 401, 'token should have expired');

  const res = await call('POST', '/refresh', { sid, proof: await refreshProof(key, sid) });
  assert.equal(res.status, 200);
  assert.equal((await call('GET', '/messages', null, (await res.json()).token)).status, 200);
});

test('step 2 - protected mode: refresh rejects bad proofs', async () => {
  const key = softwareKey(path.join(tmp('ta-key-'), 'k.json'));
  const other = softwareKey(path.join(tmp('ta-key-'), 'k.json'));
  const { sid } = await protectedLogin(key);

  const proof = await refreshProof(key, sid);
  assert.equal((await call('POST', '/refresh', { sid, proof })).status, 200);
  assert.equal((await call('POST', '/refresh', { sid, proof })).status, 401, 'replayed proof (nonce reused)');
  assert.equal((await call('POST', '/refresh', { sid, proof: await refreshProof(other, sid) })).status, 401, 'signed by another key');
  const loginProof = makeProof(key, { purpose: 'login', nonce: await nonce() });
  assert.equal((await call('POST', '/refresh', { sid, proof: loginProof })).status, 401, 'wrong purpose');
  const unknownNonce = makeProof(key, { purpose: 'refresh', sid, nonce: 'made-up' });
  assert.equal((await call('POST', '/refresh', { sid, proof: unknownNonce })).status, 401, 'nonce not issued by server');
});

test('step 2 - protected mode: login requires proof of key possession', async () => {
  const key = softwareKey(path.join(tmp('ta-key-'), 'k.json'));
  const other = softwareKey(path.join(tmp('ta-key-'), 'k.json'));
  const proof = makeProof(other, { purpose: 'login', nonce: await nonce() });
  const res = await call('POST', '/login', { user: 'alice', password: 'alice-pass', publicKey: key.publicJwk, proof });
  assert.equal(res.status, 401);
});

test('step 2 - stolen session WITHOUT the device key is useless after expiry', async () => {
  // The victim's key lives outside %APPDATA%\TokenAnchor, so the stealer can't copy it.
  // This stands in for the TPM key of step 3.
  const key = softwareKey(path.join(tmp('ta-key-'), 'k.json'));
  const { sid, token } = await protectedLogin(key);
  await sleep(2100);

  const attack = await stealAndReplay({ mode: 'protected', user: 'alice', sid, token });
  assert.equal(attack.code, 1, attack.stdout);
  assert.match(attack.stdout, /REJECTED: POST \/refresh -> HTTP 401/);
});

test('step 3 - TPM key: stolen session is rejected, real client keeps refreshing', async () => {
  const name = 'TokenAnchor-test-e2e';
  const key = tpmKey(name);
  try {
    const { sid, token } = await protectedLogin(key);
    await sleep(2100);

    // The stealer only finds session.json: a TPM key is not a file, there is nothing to copy.
    const attack = await stealAndReplay({ mode: 'protected', user: 'alice', sid, token });
    assert.equal(attack.code, 1, attack.stdout);
    assert.match(attack.stdout, /REJECTED: POST \/refresh -> HTTP 401/);

    // Meanwhile the real client, on the machine with the TPM, still refreshes fine.
    assert.equal((await call('POST', '/refresh', { sid, proof: await refreshProof(key, sid) })).status, 200);

    // HONEST LIMIT: malware still RUNNING on the victim's machine (here: another process)
    // can ask the TPM to sign, so it can keep the session alive locally. What it can't do
    // is copy the key and leave: the access ends when the malware is removed.
    const n = await nonce();
    const { stdout: localProof } = await execFile(process.execPath, ['-e', `
      const { tpmKey, makeProof } = require(${JSON.stringify(path.join(__dirname, '..', 'client', 'keystore'))});
      process.stdout.write(makeProof(tpmKey(${JSON.stringify(name)}), { purpose: 'refresh', sid: ${JSON.stringify(sid)}, nonce: ${JSON.stringify(n)} }));
    `]);
    assert.equal((await call('POST', '/refresh', { sid, proof: localProof })).status, 200);
  } finally {
    require('../native/build/Release/tpm.node').deleteKey(name);
  }
});

test('step 2 - HONEST LIMIT: stolen session WITH the software key file still works', async () => {
  const keyFile = path.join(tmp('ta-key-'), 'k.json');
  const { sid, token } = await protectedLogin(softwareKey(keyFile));
  await sleep(2100);

  const attack = await stealAndReplay({ mode: 'protected', user: 'alice', sid, token }, keyFile);
  assert.equal(attack.code, 0, attack.stdout);
  assert.match(attack.stdout, /refresh accepted/);
});
