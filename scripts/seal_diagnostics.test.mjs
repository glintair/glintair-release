import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { readInputSafe, sealBytes, writeSealedAtomic } from './seal_diagnostics.mjs';
import { unsealBytes } from './unseal_diagnostics.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const SEAL_SCRIPT = path.join(SCRIPT_DIR, 'seal_diagnostics.mjs');
const UNSEAL_SCRIPT = path.join(SCRIPT_DIR, 'unseal_diagnostics.mjs');

const strongPairA = crypto.generateKeyPairSync('rsa', {
  modulusLength: 3072,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const strongPairB = crypto.generateKeyPairSync('rsa', {
  modulusLength: 3072,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const weakRsaPair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const ecPair = crypto.generateKeyPairSync('ec', {
  namedCurve: 'P-256',
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

function flipFirstBase64Byte(b64) {
  const buf = Buffer.from(b64, 'base64');
  buf[0] ^= 0x01;
  return buf.toString('base64');
}

test('roundtrip seals and unseals UTF-8 failure-log and binary dart-symbols payloads', () => {
  const logPayload = Buffer.from('phase=build\nerror: simulated failure\n', 'utf8');
  const logEnv = sealBytes(logPayload, strongPairA.publicKey, { kind: 'failure-log' });
  const logOut = unsealBytes(logEnv, strongPairA.privateKey, { expectedKind: 'failure-log' });
  assert.equal(logOut.kind, 'failure-log');
  assert.deepEqual(logOut.plaintext, logPayload);

  const binPayload = crypto.randomBytes(65537);
  const binEnv = sealBytes(binPayload, strongPairA.publicKey, { kind: 'dart-symbols' });
  const binOut = unsealBytes(binEnv, strongPairA.privateKey, { expectedKind: 'dart-symbols' });
  assert.equal(binOut.kind, 'dart-symbols');
  assert.deepEqual(binOut.plaintext, binPayload);
});

test('tampering ciphertext, tag, iv, wrapped key, kind (AAD), or version fails decryption', () => {
  const raw = sealBytes(Buffer.from('secret-log-line'), strongPairA.publicKey, {
    kind: 'failure-log',
  });
  const base = JSON.parse(raw);

  for (const field of ['ciphertext', 'tag', 'iv', 'key']) {
    const mutated = { ...base, [field]: flipFirstBase64Byte(base[field]) };
    assert.throws(
      () => unsealBytes(JSON.stringify(mutated), strongPairA.privateKey),
      `Expected tampering '${field}' to fail`,
    );
  }

  // Swapping kind breaks GCM AAD binding even when expectedKind is omitted.
  const swappedKind = { ...base, kind: 'dart-symbols' };
  assert.throws(
    () => unsealBytes(JSON.stringify(swappedKind), strongPairA.privateKey),
    'Expected kind substitution to fail GCM AAD check',
  );

  const swappedVersion = { ...base, version: 2 };
  assert.throws(
    () => unsealBytes(JSON.stringify(swappedVersion), strongPairA.privateKey),
    'Expected unsupported version to fail',
  );

  // Wrong private key must fail.
  assert.throws(
    () => unsealBytes(raw, strongPairB.privateKey),
    'Expected wrong RSA private key to fail',
  );

  // Invalid / traversal kind strings must be rejected before sealing.
  for (const badKind of ['', '../evil', 'a.b', 'UPPER', 'has space']) {
    assert.throws(
      () => sealBytes(Buffer.from('x'), strongPairA.publicKey, { kind: badKind }),
      /Invalid envelope kind/,
      `Expected invalid kind '${badKind}' to be rejected`,
    );
  }
});

test('rejects weak RSA (<3072-bit) and non-RSA keys on both seal and unseal', () => {
  assert.throws(
    () => sealBytes(Buffer.from('x'), weakRsaPair.publicKey),
    /at least 3072 bits/,
  );
  assert.throws(
    () => sealBytes(Buffer.from('x'), ecPair.publicKey),
    /must be RSA/,
  );

  const valid = sealBytes(Buffer.from('x'), strongPairA.publicKey);
  assert.throws(
    () => unsealBytes(valid, weakRsaPair.privateKey),
    /at least 3072 bits/,
  );
  assert.throws(
    () => unsealBytes(valid, ecPair.privateKey),
    /must be RSA/,
  );
});

test('rejects symlink inputs and outputs and tails oversized log files cleanly', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'seal-test-'));
  try {
    const realFile = path.join(tmp, 'real.log');
    fs.writeFileSync(realFile, '0123456789ABCDEF');
    const symIn = path.join(tmp, 'link-in.log');
    fs.symlinkSync(realFile, symIn);

    assert.throws(() => readInputSafe(symIn), /regular non-symlink/);

    const tailed = readInputSafe(realFile, { tailOnly: true, maxBytes: 6 });
    assert.equal(tailed.toString('utf8'), '[Earlier output truncated]\nABCDEF');

    assert.throws(() => readInputSafe(realFile, { tailOnly: false, maxBytes: 6 }), /exceeds maximum/);

    const symOut = path.join(tmp, 'link-out.enc');
    fs.symlinkSync(realFile, symOut);
    assert.throws(() => writeSealedAtomic(symOut, '{}'), /symlink/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CLI seal_diagnostics.mjs -> unseal_diagnostics.mjs end-to-end roundtrip', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'seal-cli-'));
  try {
    const inPath = path.join(tmp, 'symbols.tar.gz');
    const encPath = path.join(tmp, 'symbols.enc');
    const outPath = path.join(tmp, 'symbols.restored.tar.gz');
    const privPath = path.join(tmp, 'private.pem');

    const payload = crypto.randomBytes(4096);
    fs.writeFileSync(inPath, payload);
    fs.writeFileSync(privPath, strongPairA.privateKey, { mode: 0o600 });

    execFileSync(
      process.execPath,
      [SEAL_SCRIPT, '--kind', 'dart-symbols', '--in', inPath, '--out', encPath],
      {
        env: {
          PATH: process.env.PATH,
          DIAGNOSTICS_PUBLIC_KEY_PEM: strongPairA.publicKey,
        },
        stdio: 'pipe',
      },
    );

    const encStat = fs.statSync(encPath);
    assert.equal(encStat.mode & 0o777, 0o600);

    execFileSync(
      process.execPath,
      [
        UNSEAL_SCRIPT,
        '--in',
        encPath,
        '--key',
        privPath,
        '--out',
        outPath,
        '--expected-kind',
        'dart-symbols',
      ],
      { stdio: 'pipe' },
    );

    assert.deepEqual(fs.readFileSync(outPath), payload);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
