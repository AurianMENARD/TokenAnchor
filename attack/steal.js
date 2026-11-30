// SIMULATED INFOSTEALER — for this project only.
// It targets ONE hardcoded path: TokenAnchor's own session file. Never adapt it to real apps.
// A real stealer would upload the file to the attacker's server; here, attack/loot/ plays
// the role of "what the attacker received".
const fs = require('node:fs');
const path = require('node:path');

const src = path.join(process.env.APPDATA, 'TokenAnchor', 'session.json');
const loot = path.join(__dirname, 'loot');

fs.mkdirSync(loot, { recursive: true });
fs.copyFileSync(src, path.join(loot, 'session.json'));
console.log(`[stealer] copied ${src} -> attack/loot/session.json`);
