#!/usr/bin/env node
'use strict';

// Sign one or more SHA-256 manifest files with DONSETCH_RELEASE_SIGNING_KEY
// (32-byte Ed25519 seed as 64 hex chars). Writes `<manifest>.sig` beside each
// input as standard base64 of the 64-byte signature over the exact file bytes.
//
// Fails closed when the secret is missing/empty or when its public half does
// not match the embedded RELEASE_VERIFYING_KEY_HEX (pass --expect-pub <hex>
// or read from src/release_sign.rs by default).

const fs = require('fs');
const path = require('path');
const {
  createPrivateKey,
  createPublicKey,
  sign,
} = require('crypto');

const DEFAULT_PUB_PATH = path.join(__dirname, '..', 'src', 'release_sign.rs');

function usage() {
  process.stderr.write(
    'usage: sign-release-manifests.js [--expect-pub HEX] <manifest.sha256>...\n'
  );
  process.exit(2);
}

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

function readEmbeddedPub(filePath) {
  const src = fs.readFileSync(filePath, 'utf8');
  const m = src.match(/RELEASE_VERIFYING_KEY_HEX:\s*&str\s*=\s*\n?\s*"([0-9a-fA-F]{64})"/);
  if (!m) {
    throw new Error(`could not parse RELEASE_VERIFYING_KEY_HEX from ${filePath}`);
  }
  return m[1].toLowerCase();
}

function parseArgs(argv) {
  const out = { expectPub: null, files: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--expect-pub') {
      out.expectPub = (argv[++i] || '').toLowerCase();
    } else if (a === '-h' || a === '--help') {
      usage();
    } else if (a.startsWith('-')) {
      usage();
    } else {
      out.files.push(a);
    }
  }
  return out;
}

function main() {
  const { expectPub, files } = parseArgs(process.argv.slice(2));
  if (files.length === 0) usage();

  const seedHex = (process.env.DONSETCH_RELEASE_SIGNING_KEY || '').trim();
  if (!/^[0-9a-fA-F]{64}$/.test(seedHex)) {
    process.stderr.write(
      'error: DONSETCH_RELEASE_SIGNING_KEY must be a non-empty 64-char hex Ed25519 seed\n'
    );
    process.exit(1);
  }

  const expected = (expectPub || readEmbeddedPub(DEFAULT_PUB_PATH)).toLowerCase();
  const seed = Buffer.from(seedHex, 'hex');
  const priv = ed25519PrivateKeyFromSeed(seed);
  const actualPub = rawPublicKey(priv).toString('hex');
  if (actualPub !== expected) {
    process.stderr.write(
      `error: signing seed public key ${actualPub} does not match embedded verifying key ${expected}\n`
    );
    process.exit(1);
  }

  for (const file of files) {
    const manifest = fs.readFileSync(file);
    const sig = sign(null, manifest, priv);
    if (sig.length !== 64) {
      throw new Error(`unexpected signature length ${sig.length}`);
    }
    const out = `${file}.sig`;
    fs.writeFileSync(out, `${sig.toString('base64')}\n`);
    process.stdout.write(`signed ${path.basename(file)} -> ${path.basename(out)}\n`);
  }
}

main();
