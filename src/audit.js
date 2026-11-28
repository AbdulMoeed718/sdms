const crypto = require('node:crypto');
const fs = require('node:fs');
const config = require('./config');
const { db, DB_PATH } = require('./db');

const GENESIS = '0'.repeat(64);
const ANCHOR_PATH = DB_PATH + '.head.json'; // remembers the latest log id + hash outside SQLite

// HMAC-SHA256 = SHA-256 mixed with a secret key from .env.
// Without the key, an attacker who edits the DB cannot recompute a valid chain.
function computeHash(prevHash, e) {
  const payload = JSON.stringify([e.id, e.ts, e.user_id, e.username, e.action, e.document_id, e.ip, e.success, e.details]);
  return crypto.createHmac('sha256', config.auditKey()).update(prevHash + '|' + payload).digest('hex');
}

const insertTx = db.transaction((e) => {
  const last = db.prepare('SELECT id, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1').get();
  const row = {
    id: last ? last.id + 1 : 1,
    ts: new Date().toISOString(),
    user_id: e.userId ?? null,
    username: e.username ?? null,
    action: e.action,
    document_id: e.documentId ?? null,
    ip: e.ip ?? null,
    success: e.success ? 1 : 0,
    details: e.details == null ? null : String(e.details).slice(0, 300),
    prev_hash: last ? last.entry_hash : GENESIS,
  };
  row.entry_hash = computeHash(row.prev_hash, row);
  db.prepare(`INSERT INTO audit_logs
    (id, ts, user_id, username, action, document_id, ip, success, details, prev_hash, entry_hash)
    VALUES (@id, @ts, @user_id, @username, @action, @document_id, @ip, @success, @details, @prev_hash, @entry_hash)`).run(row);
  return row;
});

function readAnchor() {
  return fs.existsSync(ANCHOR_PATH) ? JSON.parse(fs.readFileSync(ANCHOR_PATH, 'utf8')) : null;
}

// NEVER pass passwords, keys, or file contents into details.
function logEvent(e) {
  const before = db.prepare('SELECT id, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1').get();
  const a = readAnchor();
  // Only move the anchor forward if the log was still consistent with it before this insert.
  const anchorOk = !a || (before && before.id === a.id && before.entry_hash === a.entry_hash);
  const row = insertTx(e);
  if (anchorOk) fs.writeFileSync(ANCHOR_PATH, JSON.stringify({ id: row.id, entry_hash: row.entry_hash }));
  return row;
}

function verifyChain() {
  const rows = db.prepare('SELECT * FROM audit_logs ORDER BY id ASC').all();
  let expectedPrev = GENESIS;
  let expectedId = 1;

  for (const r of rows) {
    if (r.id !== expectedId) {
      return { valid: false, checked: expectedId - 1, brokenAtId: r.id,
        reason: `Row(s) missing: expected id ${expectedId} but found id ${r.id} (a log row was deleted).` };
    }
    if (r.prev_hash !== expectedPrev) {
      return { valid: false, checked: r.id - 1, brokenAtId: r.id,
        reason: 'prev_hash does not match the previous row (chain link broken).' };
    }
    if (computeHash(r.prev_hash, r) !== r.entry_hash) {
      return { valid: false, checked: r.id - 1, brokenAtId: r.id,
        reason: 'entry_hash mismatch: this row\'s contents were modified.' };
    }
    expectedPrev = r.entry_hash;
    expectedId++;
  }

  // Catch deletion of the LAST rows (chain links can't see that).
  if (fs.existsSync(ANCHOR_PATH)) {
    const a = JSON.parse(fs.readFileSync(ANCHOR_PATH, 'utf8'));
    const last = rows[rows.length - 1];
    if (!last || last.id !== a.id || last.entry_hash !== a.entry_hash) {
      return { valid: false, checked: rows.length, brokenAtId: (last ? last.id : 0) + 1,
        reason: `Tail truncated: latest log should be id ${a.id} but the table ends at ${last ? last.id : 'nothing'}.` };
    }
  }
  return { valid: true, checked: rows.length, brokenAtId: null, reason: 'Audit chain is intact.' };
}

module.exports = { logEvent, verifyChain };