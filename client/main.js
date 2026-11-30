// Electron MAIN process: has Node access, does all networking, and holds the token.
// The page (renderer) never sees the token, so an XSS in the chat could not read it.
const { app, BrowserWindow, ipcMain } = require('electron');
const fs = require('node:fs');
const path = require('node:path');

const SERVER = process.env.SERVER ?? 'http://127.0.0.1:3000';
// Like Discord, the session sits in a plain file under %APPDATA% so the user stays logged in
// across restarts. This is exactly the file an infostealer grabs.
const SESSION_FILE = path.join(process.env.APPDATA, 'TokenAnchor', 'session.json');

let session = null;
try { session = JSON.parse(fs.readFileSync(SESSION_FILE, 'utf8')); } catch { /* not logged in */ }

async function api(method, route, body) {
  const res = await fetch(SERVER + route, {
    method,
    headers: { 'content-type': 'application/json', ...(session && { authorization: `Bearer ${session.token}` }) },
    body: body && JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

ipcMain.handle('session', () => session?.user ?? null);

ipcMain.handle('login', async (_e, user, password) => {
  const { token } = await api('POST', '/login', { user, password });
  session = { mode: 'classic', user, token };
  fs.mkdirSync(path.dirname(SESSION_FILE), { recursive: true });
  fs.writeFileSync(SESSION_FILE, JSON.stringify(session));
  return user;
});

ipcMain.handle('messages', () => api('GET', '/messages'));
ipcMain.handle('send', (_e, text) => api('POST', '/messages', { text }));

ipcMain.handle('logout', async () => {
  await api('POST', '/logout').catch(() => {}); // token may already be invalid
  session = null;
  fs.rmSync(SESSION_FILE, { force: true });
});

app.whenReady().then(() => {
  // Electron defaults since v20 are the secure ones: contextIsolation on, nodeIntegration off, sandbox on.
  const win = new BrowserWindow({
    width: 480,
    height: 640,
    webPreferences: { preload: path.join(__dirname, 'preload.js') },
  });
  win.loadFile(path.join(__dirname, 'index.html'));
});

app.on('window-all-closed', () => app.quit());
