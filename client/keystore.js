// Device key + signed proofs.
//
// ⚠ INSECURE FALLBACK — softwareKey(): the private key is a plain file in %APPDATA%.
// An infostealer copies it together with the session file and can then refresh the
// session from any machine. It only exists for PCs without a TPM. The secure option is
// tpmKey(), where the private key is created inside the TPM chip and can never be exported.
//
// Every key object has the same shape, so the rest of the code doesn't care which one it is:
//   { kind, publicJwk, sign(data: Buffer) -> Buffer (64-byte raw r||s ECDSA P-256 signature) }
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function softwareKey(file) {
  let privateKey;
  try {
    privateKey = crypto.createPrivateKey({ key: JSON.parse(fs.readFileSync(file, 'utf8')), format: 'jwk' });
  } catch {
    ({ privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(privateKey.export({ format: 'jwk' })));
  }
  const { kty, crv, x, y } = privateKey.export({ format: 'jwk' }); // keep the public part only (drop "d")
  return {
    kind: 'software (INSECURE)',
    publicJwk: { kty, crv, x, y },
    // ieee-p1363 = raw r||s, the signature format JWS "ES256" expects (and what the TPM returns).
    sign: (data) => crypto.sign('sha256', data, { key: privateKey, dsaEncoding: 'ieee-p1363' }),
  };
}

// TPM key: generated inside the TPM chip by our native module (native/tpm.cc), never exportable.
// Stealing files gives the attacker nothing: there is no key file to steal.
function tpmKey(name = 'TokenAnchor-device') {
  const tpm = require('../native/build/Release/tpm.node'); // throws if not built -> caller falls back
  const xy = tpm.publicKey(name); // creates the key in the TPM on first use
  return {
    kind: 'TPM',
    publicJwk: { kty: 'EC', crv: 'P-256', x: xy.subarray(0, 32).toString('base64url'), y: xy.subarray(32).toString('base64url') },
    // The TPM signs a digest: we hash here, the chip signs. The private key never leaves it.
    sign: (data) => tpm.sign(name, crypto.createHash('sha256').update(data).digest()),
  };
}

// Builds a proof: a compact JWS (RFC 7515) signed by the device key,
//   base64url(header) . base64url(payload) . base64url(signature)
// The server verifies it with the standard `jose` library.
function makeProof(key, payload) {
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const input = `${b64({ alg: 'ES256', typ: 'tokenanchor-proof+jwt' })}.${b64({ ...payload, iat: Math.floor(Date.now() / 1000) })}`;
  return `${input}.${key.sign(Buffer.from(input)).toString('base64url')}`;
}

module.exports = { softwareKey, tpmKey, makeProof };
