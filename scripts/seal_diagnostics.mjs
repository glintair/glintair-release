#!/usr/bin/env node
/**
 * Zero-dependency offline-key hybrid encryption utility for sealing CI failure
 * logs or split Dart debug symbol archives on an ephemeral runner.
 *
 * The runner ONLY ever receives the RSA public key (modulus >= 3072 bits).
 * Plaintext is gzip-compressed and encrypted with a fresh 256-bit AES-GCM key
 * + 96-bit random IV and AAD binding protocol version + payload kind. The AES
 * key is wrapped with RSA-OAEP (SHA-256) and zeroized immediately after use.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

export const ENVELOPE_VERSION = 1;
export const ENVELOPE_ALGORITHM = 'RSA-OAEP-SHA256+AES-256-GCM';
export const MIN_RSA_MODULUS_BITS = 3072;
export const DEFAULT_LOG_MAX_BYTES = 8 * 1024 * 1024;
export const DEFAULT_BINARY_MAX_BYTES = 64 * 1024 * 1024;
const KIND_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export function buildAad(version, kind) {
  return Buffer.from(`glintair-ios-release-envelope/v${version}/${kind}`, 'utf8');
}

export function validateKind(kind) {
  if (typeof kind !== 'string' || !KIND_RE.test(kind)) {
    throw new Error('Invalid envelope kind');
  }
  return kind;
}

export function assertStrongRsaPublicKey(publicKeyPem) {
  if (typeof publicKeyPem !== 'string' || publicKeyPem.trim().length === 0) {
    throw new Error('Missing RSA public key PEM');
  }
  const key = crypto.createPublicKey(publicKeyPem);
  if (key.asymmetricKeyType !== 'rsa') {
    throw new Error('Recipient key must be RSA');
  }
  const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
  if (bits < MIN_RSA_MODULUS_BITS) {
    throw new Error(`RSA modulus must be at least ${MIN_RSA_MODULUS_BITS} bits`);
  }
  return key;
}

export function readInputSafe(filePath, { tailOnly = false, maxBytes = DEFAULT_BINARY_MAX_BYTES } = {}) {
  const stat = fs.lstatSync(filePath);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error('Input must be a regular non-symlink file');
  }
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) {
    throw new Error('maxBytes must be a positive integer');
  }
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  const fd = fs.openSync(filePath, openFlags);
  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new Error('Input descriptor is not a regular file');
    }
    if (!tailOnly && fstat.size > maxBytes) {
      throw new Error('Input exceeds maximum allowed byte size');
    }
    const readLen = Math.min(fstat.size, maxBytes);
    const offset = tailOnly ? Math.max(0, fstat.size - readLen) : 0;
    const buf = Buffer.alloc(readLen);
    let totalRead = 0;
    while (totalRead < readLen) {
      const n = fs.readSync(fd, buf, totalRead, readLen - totalRead, offset + totalRead);
      if (n <= 0) break;
      totalRead += n;
    }
    const slice = buf.subarray(0, totalRead);
    if (tailOnly && fstat.size > maxBytes) {
      const prefix = Buffer.from('[Earlier output truncated]\n', 'utf8');
      return Buffer.concat([prefix, slice]);
    }
    return slice;
  } finally {
    fs.closeSync(fd);
  }
}

export function sealBytes(plaintextBuffer, publicKeyPem, { kind = 'failure-log' } = {}) {
  validateKind(kind);
  const dataBuf = Buffer.isBuffer(plaintextBuffer)
    ? plaintextBuffer
    : Buffer.from(plaintextBuffer);
  const recipientKey = assertStrongRsaPublicKey(publicKeyPem);
  const dek = crypto.randomBytes(32);
  try {
    const iv = crypto.randomBytes(12);
    const compressed = zlib.gzipSync(dataBuf, { level: 9 });
    const aad = buildAad(ENVELOPE_VERSION, kind);
    const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv, { authTagLength: 16 });
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]);
    const tag = cipher.getAuthTag();
    const wrappedKey = crypto.publicEncrypt(
      {
        key: recipientKey,
        oaepHash: 'sha256',
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      },
      dek,
    );
    return JSON.stringify({
      version: ENVELOPE_VERSION,
      algorithm: ENVELOPE_ALGORITHM,
      kind,
      encoding: 'gzip',
      key: wrappedKey.toString('base64'),
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    });
  } finally {
    dek.fill(0);
  }
}

export function writeSealedAtomic(outputPath, content) {
  const dir = path.dirname(outputPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    const existing = fs.lstatSync(outputPath);
    if (!existing.isFile() || existing.isSymbolicLink()) {
      throw new Error('Output path must not be a symlink or directory');
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  const tmpPath = path.join(dir, `.sealed-${crypto.randomBytes(8).toString('hex')}.tmp`);
  try {
    fs.writeFileSync(tmpPath, content, { flag: 'wx', mode: 0o600 });
    fs.renameSync(tmpPath, outputPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch (_) {
      // Best-effort cleanup.
    }
    throw err;
  }
}

function parseCliArgs(argv) {
  const opts = {
    kind: 'failure-log',
    input: '',
    output: '',
    publicKeyFile: '',
    maxBytes: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--kind' && i + 1 < argv.length) {
      opts.kind = argv[++i];
    } else if (arg === '--in' && i + 1 < argv.length) {
      opts.input = argv[++i];
    } else if (arg === '--out' && i + 1 < argv.length) {
      opts.output = argv[++i];
    } else if (arg === '--public-key-file' && i + 1 < argv.length) {
      opts.publicKeyFile = argv[++i];
    } else if (arg === '--max-bytes' && i + 1 < argv.length) {
      opts.maxBytes = Number.parseInt(argv[++i], 10);
    } else {
      throw new Error('Unknown or incomplete CLI option');
    }
  }
  if (!opts.input || !opts.output) {
    throw new Error('Missing required --in or --out argument');
  }
  return opts;
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  validateKind(opts.kind);
  const publicKeyPem = opts.publicKeyFile
    ? readInputSafe(opts.publicKeyFile, { maxBytes: 64 * 1024 }).toString('utf8')
    : (process.env.DIAGNOSTICS_PUBLIC_KEY_PEM || '');
  const tailOnly = opts.kind === 'failure-log';
  const maxBytes =
    opts.maxBytes ?? (tailOnly ? DEFAULT_LOG_MAX_BYTES : DEFAULT_BINARY_MAX_BYTES);
  const payload = readInputSafe(opts.input, { tailOnly, maxBytes });
  const envelopeJson = sealBytes(payload, publicKeyPem, { kind: opts.kind });
  writeSealedAtomic(opts.output, envelopeJson);
}

const isDirectRun =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectRun) {
  try {
    main();
  } catch (_) {
    // Emit only a fixed generic error so CI logs can never leak paths or contents.
    process.stderr.write('Sealing failed.\n');
    process.exitCode = 1;
  }
}
