// Electron MAIN process: has Node access, does all networking, and holds the token.
// The page (renderer) never sees the token, so an XSS in the chat could not read it.
//
// Modes:  npm run client           -> protected, TPM key (short tokens + signed challenges)
//         npm run client:software  -> protected, INSECURE software key (fallback)
//         npm run client:classic   -> classic (long-lived token, vulnerable)
const { app, BrowserWindow, ipcMain, dialog } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const { softwareKey, tpmKey, makeProof } = require('./keystore');

const MODE = process.argv.includes('--classic') ? 'classic' : 'protected';
const SERVER = process.env.SERVER ?? 'http://127.0.0.1:3000';
// Like Discord, the session sits in a plain file under %APPDATA% so the user stays logged in
// across restarts. This is exactly the file an infostealer grabs.
const DIR = path.join(process.env.APPDATA, 'TokenAnchor');
const SESSION_FILE = path.join(DIR, 'session.json');
const KEY_FILE = path.join(DIR, 'device-key.json'); // ⚠ INSECURE software key (see keystore.js)

// Device key (protected mode only): the TPM. FAIL CLOSED: if the TPM is unusable we show an
// error and stop, we never silently downgrade. The INSECURE software key is only used when
// explicitly requested with --software-key (npm run client:software).
let key = null;
let tpmError = null;
if (MODE === 'protected') {
  if (process.argv.includes('--software-key')) {
    console.warn('[TokenAnchor] --software-key: using the INSECURE software key fallback');
    key = softwareKey(KEY_FILE);
  } else {
    try { key = tpmKey(); } catch (e) { tpmError = e.message; }
  }
}

let session = null;
try { session = JSON.parse(fs.readFileSync(SESSION_FILE, 'utf8')); } catch { /* not logged in */ }
if (session?.mode !== MODE) session = null; // a session from the other mode doesn't count

const saveSession = () => {
  fs.mkdirSync(DIR, { recursive: true });
  fs.writeFileSync(SESSION_FILE, JSON.stringify(session));
};

const request = (method, route, body) => fetch(SERVER + route, {
  method,
  headers: { 'content-type': 'application/json', ...(session && { authorization: `Bearer ${session.token}` }) },
  body: body && JSON.stringify(body),
});

// Protected mode: answer a fresh challenge with the device key to get a new access token.
async function refresh() {
  const { nonce } = await (await request('GET', '/challenge')).json();
  const proof = makeProof(key, { purpose: 'refresh', sid: session.sid, nonce });
  const res = await request('POST', '/refresh', { sid: session.sid, proof });
  if (!res.ok) return; // the retried request will 401 and the UI goes back to login
  session.token = (await res.json()).token;
  saveSession();
}

async function api(method, route, body) {
  let res = await request(method, route, body);
  // Token expired? In protected mode, renew it transparently and retry once.
  if (res.status === 401 && session?.mode === 'protected') {
    await refresh();
    res = await request(method, route, body);
  }
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

ipcMain.handle('session', () => session?.user ?? null);

ipcMain.handle('login', async (_e, user, password) => {
  if (MODE === 'classic') {
    const { token } = await api('POST', '/login', { user, password });
    session = { mode: MODE, user, token };
  } else {
    // Prove we hold the device key by signing a server challenge; the server then records our public key.
    const { nonce } = await api('GET', '/challenge');
    const proof = makeProof(key, { purpose: 'login', nonce });
    const { sid, token } = await api('POST', '/login', { user, password, publicKey: key.publicJwk, proof });
    session = { mode: MODE, user, sid, token };
  }
  saveSession();
  return user;
});

ipcMain.handle('messages', () => api('GET', '/messages'));
ipcMain.handle('send', (_e, text) => api('POST', '/messages', { text }));

ipcMain.handle('logout', async () => {
  await request('POST', '/logout').catch(() => {}); // token may already be invalid
  session = null;
  fs.rmSync(SESSION_FILE, { force: true });
});

app.whenReady().then(() => {
  if (tpmError) {
    dialog.showErrorBox('TPM unavailable', `Could not use the TPM: ${tpmError}\n\n`
      + 'To run anyway with the INSECURE software key (stealable by an infostealer), start the app with:\n'
      + 'npm run client:software');
    return app.quit();
  }
  // Electron defaults since v20 are the secure ones: contextIsolation on, nodeIntegration off, sandbox on.
  const win = new BrowserWindow({
    width: 480,
    height: 640,
    title: `TokenAnchor Chat (${MODE} mode${key ? `, ${key.kind} key` : ''})`,
    webPreferences: { preload: path.join(__dirname, 'preload.js') },
  });
  win.on('page-title-updated', (e) => e.preventDefault()); // keep the mode visible in the title bar
  win.loadFile(path.join(__dirname, 'index.html'));
});

app.on('window-all-closed', () => app.quit());
