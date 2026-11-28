const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { db, VAULT_DIR } = require('../src/db');

const BASE = 'http://localhost:3000';
let passed = 0, failed = 0;
const check = (name, cond, info = '') => {
  console.log(`  ${cond ? 'PASS' : 'FAIL'}  ${name}${info ? '  -> ' + info : ''}`);
  cond ? passed++ : failed++;
};
const head = (t) => console.log(`\n=== ${t} ===`);

async function login(username, password) {
  const r = await fetch(BASE + '/api/auth/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  if (!r.ok) throw new Error(`login failed for ${username}: HTTP ${r.status}`);
  return r.headers.getSetCookie()[0].split(';')[0];
}

async function call(cookie, method, url, body) {
  const opts = { method, headers: { Cookie: cookie } };
  if (body instanceof FormData) opts.body = body;
  else if (body) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
  const r = await fetch(BASE + url, opts);
  return { status: r.status, text: await r.text() };
}

const fileForm = (name, content) => {
  const fd = new FormData();
  fd.append('file', new Blob([content]), name);
  return fd;
};

(async () => {
  const admin = await login('admin', 'Admin@12345');
  const alice = await login('alice', 'Alice@12345');
  const bob = await login('bob', 'Bob@12345');

  const secret = 'ALICE CONFIDENTIAL: salary list 2026';
  const up = await call(alice, 'POST', '/api/documents', fileForm('alice-salaries.txt', secret));
  const id = JSON.parse(up.text).id;
  const bobId = db.prepare("SELECT id FROM users WHERE username='bob'").get().id;
  const doc = db.prepare('SELECT * FROM documents WHERE id=?').get(id);
  const file = path.join(VAULT_DIR, doc.storage_name + '.enc');
  console.log('Alice uploaded document:', id);

  head('TEST 1: Unauthorized document access');
  let r = await call(alice, 'GET', `/api/documents/${id}/download`);
  check('Alice (owner) can download', r.status === 200 && r.text === secret, `HTTP ${r.status}`);
  r = await call(bob, 'GET', `/api/documents/${id}/download`);
  check('Bob (no permission) is blocked', r.status === 403, `HTTP ${r.status} ${r.text}`);

  head('TEST 2: Identifier manipulation (IDOR)');
  const mutated = id.slice(0, -1) + (id.endsWith('0') ? '1' : '0');
  r = await call(bob, 'GET', `/api/documents/${mutated}/download`);
  check('Bob edits 1 char of the ID', r.status === 403, `HTTP ${r.status}`);
  r = await call(bob, 'GET', `/api/documents/${crypto.randomUUID()}/download`);
  check('Bob guesses a random UUID', r.status === 403, `HTTP ${r.status}`);
  r = await call(bob, 'GET', '/api/documents/1/download');
  check('Bob tries a sequential number "1"', r.status === 403, `HTTP ${r.status}`);

  head('TEST 3: Storage exposure');
  const bytes = fs.readFileSync(file);
  console.log('  File on disk      :', path.basename(file));
  console.log('  First 32 bytes hex:', bytes.subarray(0, 32).toString('hex'));
  check('Filename is a random UUID, not "alice-salaries.txt"',
    /^[0-9a-f-]{36}\.enc$/.test(path.basename(file)) && !file.includes('alice'));
  check('Plaintext words are NOT found inside the file', !bytes.includes(Buffer.from('CONFIDENTIAL')));

  head('TEST 4: Document modification (1 byte flipped on disk)');
  const orig = Buffer.from(bytes);
  const bad = Buffer.from(bytes);
  bad[0] ^= 1;
  fs.writeFileSync(file, bad);
  r = await call(alice, 'GET', `/api/documents/${id}/download`);
  check('Download refused after tampering', r.status === 409, `HTTP ${r.status} ${r.text.slice(0, 140)}`);
  fs.writeFileSync(file, orig);
  r = await call(alice, 'GET', `/api/documents/${id}/download`);
  check('Original byte restored, download works again', r.status === 200 && r.text === secret);

  head('TEST 5: Privilege misuse');
  r = await call(alice, 'POST', `/api/documents/${id}/share`, { username: 'bob', role: 'viewer' });
  check('Alice shares with Bob as viewer', r.status === 200);
  r = await call(bob, 'GET', `/api/documents/${id}/download`);
  check('Bob (viewer) can read', r.status === 200);
  r = await call(bob, 'PUT', `/api/documents/${id}`, fileForm('x.txt', 'hacked'));
  check('Viewer Bob cannot EDIT', r.status === 403, `HTTP ${r.status}`);
  r = await call(bob, 'DELETE', `/api/documents/${id}`);
  check('Viewer Bob cannot DELETE', r.status === 403, `HTTP ${r.status}`);
  r = await call(bob, 'POST', `/api/documents/${id}/share`, { username: 'admin', role: 'editor' });
  check('Viewer Bob cannot SHARE', r.status === 403, `HTTP ${r.status}`);
  r = await call(admin, 'GET', `/api/documents/${id}/download`);
  check('Admin cannot read Alice\'s document', r.status === 403, `HTTP ${r.status}`);
  r = await call(admin, 'DELETE', `/api/documents/${id}`);
  check('Admin cannot delete Alice\'s document', r.status === 403, `HTTP ${r.status}`);

  head('TEST 6: Permission revocation');
  r = await call(bob, 'GET', `/api/documents/${id}/download`);
  check('Before revoke: Bob can download', r.status === 200);
  r = await call(alice, 'DELETE', `/api/documents/${id}/share/${bobId}`);
  check('Alice revokes Bob', r.status === 200);
  r = await call(bob, 'GET', `/api/documents/${id}/download`);
  check('After revoke: Bob blocked on very next request', r.status === 403, `HTTP ${r.status}`);
  console.log('  LIMITATION: a copy Bob already downloaded cannot be taken back.');

  head('TEST 7: Audit tampering');
  let v = JSON.parse((await call(admin, 'GET', '/api/audit/verify')).text);
  check('Untouched chain is valid', v.valid === true, `${v.checked} entries`);
  const ids = db.prepare('SELECT id FROM audit_logs ORDER BY id').all();
  const editId = ids[Math.floor(ids.length / 2)].id;
  const delId = ids[Math.floor(ids.length / 2) + 1].id;

  const before = db.prepare('SELECT * FROM audit_logs WHERE id=?').get(editId);
  db.prepare("UPDATE audit_logs SET username='nobody', success=1, details='TAMPERED' WHERE id=?").run(editId);
  v = JSON.parse((await call(admin, 'GET', '/api/audit/verify')).text);
  check(`Edited row ${editId} detected`, v.valid === false && v.brokenAtId === editId, v.reason);
  db.prepare('UPDATE audit_logs SET username=?, success=?, details=? WHERE id=?')
    .run(before.username, before.success, before.details, editId);

  const gone = db.prepare('SELECT * FROM audit_logs WHERE id=?').get(delId);
  db.prepare('DELETE FROM audit_logs WHERE id=?').run(delId);
  v = JSON.parse((await call(admin, 'GET', '/api/audit/verify')).text);
  check(`Deleted row ${delId} detected`, v.valid === false && v.brokenAtId === delId + 1, v.reason);
  db.prepare(`INSERT INTO audit_logs (id, ts, user_id, username, action, document_id, ip, success, details, prev_hash, entry_hash)
    VALUES (@id, @ts, @user_id, @username, @action, @document_id, @ip, @success, @details, @prev_hash, @entry_hash)`).run(gone);
  v = JSON.parse((await call(admin, 'GET', '/api/audit/verify')).text);
  check('Rows restored, chain valid again', v.valid === true);

  console.log(`\nRESULT: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error('Script error (is the server running?):', e.message); process.exit(1); });