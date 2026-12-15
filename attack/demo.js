// End-to-end demo: the same infostealer attack against the 3 configurations.
// Starts its own server (access token TTL 5 s) and a headless "victim" client that writes its
// files exactly like the Electron app, but into a temporary %APPDATA% (your real one is untouched).
// The attacker replays the stolen files twice: right after the theft, then after token expiry.
process.env.ACCESS_TTL = '5';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const { promisify } = require('node:util');
const execFile = promisify(require('node:child_process').execFile);
const app = require('../server/server');
const { softwareKey, tpmKey, makeProof } = require('../client/keystore');

const TPM_KEY_NAME = 'TokenAnchor-demo';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const indent = (text) => text.trim().split('\n').map((l) => `    ${l}`).join('\n');

async function main() {
  const srv = app.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const url = `http://127.0.0.1:${srv.address().port}`;
  const call = async (method, route, body) => fetch(url + route, {
    method,
    headers: { 'content-type': 'application/json' },
    body: body && JSON.stringify(body),
  });
  const nonce = async () => (await (await call('GET', '/challenge')).json()).nonce;
  const tmpDirs = [];

  // The victim logs in and saves its files like client/main.js. Returns { appdata, session, key }.
  async function victimLogin(kind) {
    const appdata = fs.mkdtempSync(path.join(os.tmpdir(), 'ta-demo-'));
    tmpDirs.push(appdata);
    const dir = path.join(appdata, 'TokenAnchor');
    fs.mkdirSync(dir);
    let session;
    let key = null;
    if (kind === 'classic') {
      const { token } = await (await call('POST', '/login', { user: 'alice', password: 'alice-pass' })).json();
      session = { mode: 'classic', user: 'alice', token };
    } else {
      key = kind === 'tpm' ? tpmKey(TPM_KEY_NAME) : softwareKey(path.join(dir, 'device-key.json'));
      const proof = makeProof(key, { purpose: 'login', nonce: await nonce() });
      const res = await call('POST', '/login', { user: 'alice', password: 'alice-pass', publicKey: key.publicJwk, proof });
      const { sid, token } = await res.json();
      session = { mode: 'protected', user: 'alice', sid, token };
    }
    fs.writeFileSync(path.join(dir, 'session.json'), JSON.stringify(session));
    return { appdata, session, key };
  }

  async function run(script, appdata) {
    const env = { ...process.env, APPDATA: appdata, SERVER: url };
    try {
      const { stdout } = await execFile(process.execPath, [path.join(__dirname, script)], { env });
      return { ok: true, out: stdout };
    } catch (e) {
      return { ok: false, out: e.stdout };
    }
  }

  const scenarios = [
    { kind: 'classic', title: 'classic mode (long-lived bearer token)' },
    { kind: 'software', title: 'protected mode + software key (INSECURE fallback)' },
    { kind: 'tpm', title: 'protected mode + TPM key' },
  ];
  const summary = [];

  try {
    for (const [i, s] of scenarios.entries()) {
      console.log(`\n=== ${i + 1}. ${s.title} ===`);
      let victim;
      try {
        victim = await victimLogin(s.kind);
      } catch (e) {
        console.log(`  skipped: ${e.message}`);
        continue;
      }
      console.log('  victim logged in as alice; infostealer runs:');
      console.log(indent((await run('steal.js', victim.appdata)).out));

      console.log('  attacker replays right away (other machine):');
      const now = await run('replay.js', victim.appdata);
      console.log(indent(now.out));

      console.log('  ... 6 s later (access tokens live 5 s here, 5 min by default) ...');
      await sleep(6000);
      const later = await run('replay.js', victim.appdata);
      console.log(indent(later.out));

      if (victim.key) {
        const { sid } = victim.session;
        const proof = makeProof(victim.key, { purpose: 'refresh', sid, nonce: await nonce() });
        const res = await call('POST', '/refresh', { sid, proof });
        console.log(`  meanwhile the victim's own app refreshes its token: HTTP ${res.status}`);
      }
      summary.push([s.title, now.ok, later.ok]);
    }

    const cell = (ok) => (ok ? 'ATTACK WORKS' : 'REJECTED').padEnd(20);
    console.log('\n=== Summary ===');
    console.log(`  ${'configuration'.padEnd(52)}${'right after theft'.padEnd(20)}after token expiry`);
    for (const [title, now, later] of summary) console.log(`  ${title.padEnd(52)}${cell(now)}${cell(later)}`.trimEnd());
  } finally {
    srv.close();
    fs.rmSync(path.join(__dirname, 'loot'), { recursive: true, force: true });
    for (const d of tmpDirs) fs.rmSync(d, { recursive: true, force: true });
    try { require('../native/build/Release/tpm.node').deleteKey(TPM_KEY_NAME); } catch { /* no TPM key created */ }
  }
}

main();
