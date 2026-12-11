import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';

export const MAX_ARTIFACT_BYTES = 8 * 1024 * 1024;

export function requireCondition(condition, message) {
  if (!condition) throw new Error(message);
}

export function identifier(value, field) {
  requireCondition(typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(value),
    field + ' must contain 1–64 letters, digits, dots, hyphens, or underscores and start with a letter or digit.');
  return value;
}

export function count(value, min, max, field) {
  requireCondition(Number.isInteger(value) && value >= min && value <= max, field + ' must be an integer from ' + min + ' to ' + max + '.');
  return value;
}

export function fields(value, expected, what) {
  requireCondition(value && typeof value === 'object' && !Array.isArray(value), what + ' must be an object.');
  requireCondition(Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key)),
    what + ' must contain exactly these fields: ' + expected.join(', ') + '.');
}

export function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export async function readBounded(path, limit) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    requireCondition(stat.isFile(), 'Input must be a regular file.');
    requireCondition(stat.size <= limit, 'Input exceeds the byte limit of ' + limit + '.');
    const buffer = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < buffer.length) {
      const result = await file.read(buffer, offset, buffer.length - offset, offset);
      requireCondition(result.bytesRead > 0, 'Input changed while reading.');
      offset += result.bytesRead;
    }
    const result = await file.read(Buffer.alloc(1), 0, 1, buffer.length);
    requireCondition(result.bytesRead === 0, 'Input changed while reading.');
    return buffer;
  } finally {
    await file.close();
  }
}

export function trustedKey(value) {
  requireCondition(typeof value === 'string' && value.startsWith('-----BEGIN PUBLIC KEY-----'), 'Provide a PEM public key.');
  const key = createPublicKey(value);
  requireCondition(key.asymmetricKeyType === 'ed25519', 'The trust key must be Ed25519.');
  return key.export({ type: 'spki', format: 'pem' }).toString();
}

function payload(manifest) {
  fields(manifest, ['schema', 'hardware', 'version', 'sequence', 'bytes', 'sha256'], 'Manifest');
  requireCondition(manifest.schema === 1, 'Unsupported manifest schema.');
  const hardware = identifier(manifest.hardware, 'Hardware class');
  const version = identifier(manifest.version, 'Firmware version');
  const sequence = count(manifest.sequence, 1, Number.MAX_SAFE_INTEGER, 'Manifest sequence');
  const bytes = count(manifest.bytes, 1, MAX_ARTIFACT_BYTES, 'Image size');
  requireCondition(typeof manifest.sha256 === 'string' && /^[a-f0-9]{64}$/.test(manifest.sha256), 'Invalid SHA-256 digest.');
  return { schema: 1, hardware, version, sequence, bytes, sha256: manifest.sha256 };
}

function signingBytes(manifest) {
  return Buffer.from('bootrill-manifest-v1\x00' + JSON.stringify(manifest), 'utf8');
}

export function signManifest(keyText, bytes, hardware, version, sequence) {
  const key = createPrivateKey(keyText);
  requireCondition(key.asymmetricKeyType === 'ed25519', 'The signing key must be Ed25519.');
  const manifest = payload({ schema: 1, hardware, version, sequence, bytes: bytes.length, sha256: digest(bytes) });
  return { manifest, signature: sign(null, signingBytes(manifest), key).toString('base64') };
}

export function verifyManifest(document, publicKey) {
  fields(document, ['manifest', 'signature'], 'Signed document');
  const manifest = payload(document.manifest);
  requireCondition(typeof document.signature === 'string' && /^[A-Za-z0-9+/]{86}==$/.test(document.signature),
    'Expected a base64 Ed25519 signature.');
  const signature = Buffer.from(document.signature, 'base64');
  requireCondition(signature.toString('base64') === document.signature &&
    verify(null, signingBytes(manifest), publicKey, signature), 'Manifest signature verification failed.');
  return manifest;
}

export function matchesArtifact(bytes, manifest) {
  return bytes.length === manifest.bytes && digest(bytes) === manifest.sha256;
}
