// Step 3 proof (hardware part): the key really lives in the TPM and cannot be taken out.
const { test, after } = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const tpm = require('./build/Release/tpm.node');
const { tpmKey } = require('../client/keystore');

const NAME = 'TokenAnchor-test-unit';
after(() => tpm.deleteKey(NAME));

test('step 3 - TPM key is persisted, hardware-backed and not exportable', () => {
  const first = tpm.publicKey(NAME);
  assert.equal(first.length, 64, 'P-256 public key = 32-byte X + 32-byte Y');
  assert.deepEqual(tpm.publicKey(NAME), first, 'reopening gives the same key (persisted)');
  assert.deepEqual(tpm.keyInfo(NAME), { hardware: true, exportable: false });
  assert.throws(() => tpm.exportPrivateKey(NAME), /NCryptExportKey\(private\) failed/);
});

test('step 3 - TPM signature verifies with standard crypto (ECDSA P-256)', (t) => {
  const key = tpmKey(NAME);
  const data = Buffer.from('hello TPM');
  const start = performance.now();
  const sig = key.sign(data);
  t.diagnostic(`one TPM signature took ${Math.round(performance.now() - start)} ms`);

  const pub = crypto.createPublicKey({ key: key.publicJwk, format: 'jwk' });
  const verify = (d) => crypto.verify('sha256', d, { key: pub, dsaEncoding: 'ieee-p1363' }, sig);
  assert.ok(verify(data), 'valid signature');
  assert.ok(!verify(Buffer.from('tampered')), 'signature does not match other data');
});
