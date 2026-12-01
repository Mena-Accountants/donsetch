#!/usr/bin/env node
'use strict';

// Offline helper: mint an Ed25519 seed for DonSeTch release manifest signing.
// Prints the public key (embed in src/release_sign.rs + npm/install.js) and the
// private seed (set as GitHub Actions secret DONSETCH_RELEASE_SIGNING_KEY).
// Never commit the private seed. Run this on a trusted offline machine only.

const crypto = require('crypto');
const { createPrivateKey, createPublicKey } = crypto;

function ed25519PrivateKeyFromSeed(seed) {
  if (!Buffer.isBuffer(seed) || seed.length !== 32) {
    throw new Error('seed must be 32 raw bytes');
  }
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

const seed = crypto.randomBytes(32);
const priv = ed25519PrivateKeyFromSeed(seed);
const pubHex = rawPublicKey(priv).toString('hex');
const seedHex = seed.toString('hex');

process.stdout.write(
  [
    'DonSeTch release signing keypair (offline)',
    '',
    '1. Public key — replace RELEASE_VERIFYING_KEY_HEX in:',
    '   - src/release_sign.rs',
    '   - npm/install.js  (RELEASE_VERIFYING_KEY_HEX)',
    pubHex,
    '',
    '2. Private seed — set as GitHub Actions repository secret:',
    '   Name: DONSETCH_RELEASE_SIGNING_KEY',
    '   Value (64 hex chars, never commit):',
    seedHex,
    '',
    '3. Commit only the public key change. Discard this terminal scrollback',
    '   after storing the secret in GitHub.',
    '',
  ].join('\n')
);
