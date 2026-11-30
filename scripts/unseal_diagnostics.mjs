#!/usr/bin/env node
/**
 * Zero-dependency offline decryption utility for envelopes produced by
 * `seal_diagnostics.mjs`. Run locally on an operator workstation with the
 * offline RSA private key (>= 3072 bits) — never upload the private key to CI.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

import {
  buildAad,
  ENVELOPE_ALGORITHM,
  ENVELOPE_VERSION,
  MIN_RSA_MODULUS_BITS,
  readInputSafe,
  validateKind,
  writeSealedAtomic,
} from './seal_diagnostics.mjs';

export const MAX_ENVELOPE_BYTES = 128 * 1024 * 1024;
export const MAX_DECOMPRESSED_BYTES = 128 * 1024 * 1024;

export function assertStrongRsaPrivateKey(privateKeyPem, passphrase) {
  if (typeof privateKeyPem !== 'string' || privateKeyPem.trim().length === 0) {
    throw new Error('Missing RSA private key PEM');
  }
  const key = crypto.createPrivateKey(
    passphrase ? { key: privateKeyPem, passphrase } : privateKeyPem,
  );
  if (key.asymmetricKeyType !== 'rsa') {
    throw new Error('Private key must be RSA');
  }
  const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
  if (bits < MIN_RSA_MODULUS_BITS) {
    throw new Error(`RSA modulus must be at least ${MIN_RSA_MODULUS_BITS} bits`);
  }
  return key;
}

export function unsealBytes(envelopeJson, privateKeyPem, { expectedKind = null, passphrase = '' } = {}) {
  const privateKey = assertStrongRsaPrivateKey(privateKeyPem, passphrase || undefined);
  let parsed;
  try {
    parsed = JSON.parse(envelopeJson);
  } catch (_) {
    throw new Error('Envelope is not valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Envelope root must be a JSON object');
  }
  if (parsed.version !== ENVELOPE_VERSION) {
    throw new Error(`Unsupported envelope version: ${parsed.version}`);
  }
  if (parsed.algorithm !== ENVELOPE_ALGORITHM) {
    throw new Error(`Unsupported envelope algorithm: ${parsed.algorithm}`);
  }
  if (parsed.encoding !== 'gzip') {
    throw new Error(`Unsupported envelope encoding: ${parsed.encoding}`);
  }
  const kind = validateKind(parsed.kind);
  if (expectedKind !== null && kind !== expectedKind) {
    throw new Error(`Envelope kind mismatch: expected '${expectedKind}', got '${kind}'`);
  }
  for (const field of ['key', 'iv', 'tag', 'ciphertext']) {
    if (typeof parsed[field] !== 'string' || parsed[field].length === 0) {
      throw new Error(`Missing envelope field: ${field}`);
    }
  }

  const wrappedKey = Buffer.from(parsed.key, 'base64');
  const iv = Buffer.from(parsed.iv, 'base64');
  const tag = Buffer.from(parsed.tag, 'base64');
  const ciphertext = Buffer.from(parsed.ciphertext, 'base64');

  if (iv.length !== 12) {
    throw new Error('Invalid AES-GCM IV length (expected 12 bytes)');
  }
  if (tag.length !== 16) {
    throw new Error('Invalid AES-GCM auth tag length (expected 16 bytes)');
  }

  const dek = crypto.privateDecrypt(
    {
      key: privateKey,
      oaepHash: 'sha256',
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
    },
    wrappedKey,
  );
  try {
    if (dek.length !== 32) {
      throw new Error('Unwrapped AES key length is invalid');
    }
    const aad = buildAad(parsed.version, kind);
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, iv, { authTagLength: 16 });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const plaintext = zlib.gunzipSync(compressed, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
    return { kind, plaintext };
  } finally {
    dek.fill(0);
  }
}

function parseCliArgs(argv) {
  const opts = {
    input: '',
    keyFile: '',
    output: '',
    expectedKind: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--in' && i + 1 < argv.length) {
      opts.input = argv[++i];
    } else if (arg === '--key' && i + 1 < argv.length) {
      opts.keyFile = argv[++i];
    } else if (arg === '--out' && i + 1 < argv.length) {
      opts.output = argv[++i];
    } else if (arg === '--expected-kind' && i + 1 < argv.length) {
      opts.expectedKind = argv[++i];
    } else {
      throw new Error(`Unknown or incomplete option: ${arg}`);
    }
  }
  if (!opts.input || !opts.keyFile || !opts.output) {
    throw new Error(
      'Usage: node scripts/unseal_diagnostics.mjs --in <envelope.enc> --key <private.pem> --out <output> [--expected-kind <kind>]',
    );
  }
  return opts;
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const envelopeJson = readInputSafe(opts.input, { maxBytes: MAX_ENVELOPE_BYTES }).toString('utf8');
  const privateKeyPem = readInputSafe(opts.keyFile, { maxBytes: 64 * 1024 }).toString('utf8');
  const passphrase = process.env.DIAGNOSTICS_PRIVATE_KEY_PASSPHRASE || '';
  const { kind, plaintext } = unsealBytes(envelopeJson, privateKeyPem, {
    expectedKind: opts.expectedKind,
    passphrase,
  });
  writeSealedAtomic(opts.output, plaintext);
  process.stdout.write(`Unsealed '${kind}' (${plaintext.length} bytes) -> ${opts.output}\n`);
}

const isDirectRun =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectRun) {
  try {
    main();
  } catch (err) {
    process.stderr.write(`Unseal failed: ${err.message}\n`);
    process.exitCode = 1;
  }
}
