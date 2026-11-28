const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
process.env.SDMS_DB = path.join(os.tmpdir(), 'sdms-selftest.db');
for (const f of [process.env.SDMS_DB, process.env.SDMS_DB + '.head.json']) if (fs.existsSync(f)) fs.rmSync(f);

const assert = require('node:assert');
const crypto = require('node:crypto');
const C = require('../src/crypto');
const { logEvent, verifyChain } = require('../src/audit');
const { db } = require('../src/db');

let n = 0;
const ok = (msg) => console.log(`  PASS ${++n}. ${msg}`);

console.log('--- CRYPTO ---');
const docId = crypto.randomUUID();
const plain = Buffer.from('Top secret semester project text');
const enc = C.encryptDocument(plain, docId);
const meta = { file_iv: enc.fileIv, file_tag: enc.fileTag, wrapped_dek: enc.wrappedDek, dek_iv: enc.dekIv, dek_tag: enc.dekTag, sha256: enc.sha256 };

assert(!enc.ciphertext.includes(plain)); ok('Ciphertext does not contain the plaintext');
assert.deepStrictEqual(C.decryptDocument(enc.ciphertext, meta, docId), plain); ok('Encrypt then decrypt returns the original');

const flipped = Buffer.from(enc.ciphertext); flipped[0] ^= 1;
assert.throws(() => C.decryptDocument(flipped, meta, docId), C.IntegrityError); ok('1 flipped byte is detected (tamper test)');
assert.throws(() => C.decryptDocument(enc.ciphertext, meta, crypto.randomUUID()), C.IntegrityError); ok('Ciphertext cannot be swapped to another document ID');

const h = C.hashPassword('Alice@12345');
assert(C.verifyPassword('Alice@12345', h)); assert(!C.verifyPassword('wrong', h)); ok('Password hash verifies right and rejects wrong');

console.log('--- AUDIT ---');
for (let i = 1; i <= 5; i++) logEvent({ userId: 1, username: 'alice', action: 'TEST_EVENT', success: true, details: 'event ' + i });
assert.strictEqual(verifyChain().valid, true); ok('Fresh chain verifies');

db.prepare("UPDATE audit_logs SET details='HACKED' WHERE id=3").run();
let v = verifyChain(); assert(!v.valid && v.brokenAtId === 3); ok('Edited row 3 detected: ' + v.reason);
db.prepare("UPDATE audit_logs SET details='event 3' WHERE id=3").run();
assert.strictEqual(verifyChain().valid, true); ok('Restored row verifies again');

db.prepare('DELETE FROM audit_logs WHERE id=2').run();
v = verifyChain(); assert(!v.valid); ok('Deleted row detected: ' + v.reason);

console.log(`\nAll ${n} checks passed. Phase 1 is working.`);