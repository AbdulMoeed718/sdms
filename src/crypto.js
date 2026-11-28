const crypto = require('node:crypto');
const config = require('./config');

class IntegrityError extends Error {
  constructor(message) {
    super(message);
    this.name = 'IntegrityError';
    this.code = 'INTEGRITY_FAIL';
  }
}

const sha256Hex = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const b64 = (buf) => buf.toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64');

// ---- Key wrapping: the KEK encrypts (wraps) each document's DEK ----
function wrapDek(dek, docId) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', config.kek(), iv, { authTagLength: 16 });
  c.setAAD(Buffer.from('dek:' + docId));
  const wrapped = Buffer.concat([c.update(dek), c.final()]);
  return { wrappedDek: b64(wrapped), dekIv: b64(iv), dekTag: b64(c.getAuthTag()) };
}

function unwrapDek(meta, docId) {
  const d = crypto.createDecipheriv('aes-256-gcm', config.kek(), unb64(meta.dek_iv), { authTagLength: 16 });
  d.setAAD(Buffer.from('dek:' + docId));
  d.setAuthTag(unb64(meta.dek_tag));
  return Buffer.concat([d.update(unb64(meta.wrapped_dek)), d.final()]);
}

// ---- Document encryption: fresh DEK + fresh IV every time (also for edits) ----
function encryptDocument(plaintext, docId) {
  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', dek, iv, { authTagLength: 16 });
  c.setAAD(Buffer.from('doc:' + docId)); // binds ciphertext to this document ID
  const ciphertext = Buffer.concat([c.update(plaintext), c.final()]);
  const fileTag = c.getAuthTag();
  const wrap = wrapDek(dek, docId);
  dek.fill(0); // wipe plaintext key from memory
  return {
    ciphertext,
    fileIv: b64(iv),
    fileTag: b64(fileTag),
    wrappedDek: wrap.wrappedDek,
    dekIv: wrap.dekIv,
    dekTag: wrap.dekTag,
    sha256: sha256Hex(plaintext),
  };
}

// meta = the documents row from SQLite. Throws IntegrityError on ANY tampering.
function decryptDocument(ciphertext, meta, docId) {
  let dek;
  try {
    dek = unwrapDek(meta, docId);
  } catch {
    throw new IntegrityError('Wrapped key failed authentication (database record tampered or wrong KEK).');
  }
  let plaintext;
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', dek, unb64(meta.file_iv), { authTagLength: 16 });
    d.setAAD(Buffer.from('doc:' + docId));
    d.setAuthTag(unb64(meta.file_tag));
    plaintext = Buffer.concat([d.update(ciphertext), d.final()]);
  } catch {
    throw new IntegrityError('AES-256-GCM authentication failed: stored file was modified or corrupted.');
  } finally {
    dek.fill(0);
  }
  if (sha256Hex(plaintext) !== meta.sha256) {
    throw new IntegrityError('SHA-256 mismatch: decrypted content does not match the stored hash.');
  }
  return plaintext;
}

// ---- Passwords: scrypt with a random salt per user ----
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function verifyPassword(password, stored) {
  const [scheme, saltHex, hashHex] = String(stored).split('$');
  if (scheme !== 'scrypt' || !saltHex || !hashHex) return false;
  const expected = Buffer.from(hashHex, 'hex');
  const actual = crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), expected.length, { N: 16384, r: 8, p: 1 });
  return crypto.timingSafeEqual(actual, expected); // constant-time comparison
}

module.exports = { IntegrityError, sha256Hex, encryptDocument, decryptDocument, hashPassword, verifyPassword };