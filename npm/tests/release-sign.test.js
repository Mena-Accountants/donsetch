'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { createPrivateKey, createPublicKey, sign } = require('crypto');
const {
  RELEASE_VERIFYING_KEY_HEX,
  verifyManifestSignature,
} = require('../install.js');

function ed25519PrivateKeyFromSeed(seed) {
  const der = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    seed,
  ]);
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

function rawPublicKey(priv) {
  const pub = createPublicKey(priv);
  const spki = pub.export({ type: 'spki', format: 'der' });
  return spki.subarray(spki.length - 32);
}

test('embedded verifying key is 32-byte hex', () => {
  assert.match(RELEASE_VERIFYING_KEY_HEX, /^[0-9a-f]{64}$/);
});

test('node crypto verifies a signed SHA-256 manifest', () => {
  const seed = crypto.randomBytes(32);
  const priv = ed25519PrivateKeyFromSeed(seed);
  const pubHex = rawPublicKey(priv).toString('hex');
  const manifest =
    'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789  donsetch-linux-x64.tar.gz\n';
  const sig = sign(null, Buffer.from(manifest, 'utf8'), priv);
  verifyManifestSignature(manifest, sig.toString('base64'), pubHex);
  assert.throws(
    () => verifyManifestSignature(manifest.replace('a', 'b'), sig.toString('base64'), pubHex),
    /signature verification failed/
  );
});
