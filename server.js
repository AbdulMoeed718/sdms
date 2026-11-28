const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const multer = require('multer');

const config = require('./src/config');
const { db, VAULT_DIR } = require('./src/db');
const C = require('./src/crypto');
const { logEvent, verifyChain } = require('./src/audit');

// Fail fast if secrets are missing.
config.kek(); config.auditKey(); config.jwtSecret();

const app = express();
app.disable('x-powered-by');

// ---------- Security headers ----------
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'");
  next();
});
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// ---------- Helpers ----------
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RANK = { viewer: 1, editor: 2, owner: 3 };
const now = () => new Date().toISOString();

function audit(req, action, success, documentId, details) {
  logEvent({
    userId: req.user ? req.user.id : null,
    username: req.user ? req.user.username : null,
    action,
    documentId: documentId && UUID_RE.test(documentId) ? documentId : null,
    ip: req.ip,
    success,
    details,
  });
}

const cleanName = (n) =>
  path.basename(String(n || 'file')).replace(/[^\w.\-() ]/g, '_').slice(0, 150) || 'file';

// ---------- Auth middleware ----------
function requireAuth(req, res, next) {
  const token = req.cookies.token;
  if (!token) return res.status(401).json({ error: 'Not logged in' });
  try {
    const p = jwt.verify(token, config.jwtSecret(), { algorithms: ['HS256'] });
    // Always re-read the user from the DB so deleted users / role changes apply immediately.
    const u = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(p.sub);
    if (!u) throw new Error('user gone');
    req.user = u;
    next();
  } catch {
    res.clearCookie('token');
    res.status(401).json({ error: 'Session invalid or expired' });
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    audit(req, 'PRIVILEGE_MISUSE', false, null, `non-admin tried ${req.method} ${req.path}`);
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
}

// Checks the LIVE permission row in SQLite on every single request.
function requireDocAccess(minRole) {
  return (req, res, next) => {
    const raw = String(req.params.id);
    const doc = UUID_RE.test(raw) ? db.prepare('SELECT * FROM documents WHERE id = ?').get(raw) : undefined;
    const perm = doc
      ? db.prepare('SELECT role FROM permissions WHERE document_id = ? AND user_id = ?').get(raw, req.user.id)
      : undefined;
    if (!perm) {
      // Same answer whether the doc is missing or just not yours: no information leak.
      audit(req, 'UNAUTHORIZED_ACCESS', false, raw, `${req.method} ${req.path} needs ${minRole}`);
      return res.status(403).json({ error: 'Forbidden' });
    }
    if (RANK[perm.role] < RANK[minRole]) {
      audit(req, 'PRIVILEGE_MISUSE', false, raw, `${req.method} ${req.path}: has ${perm.role}, needs ${minRole}`);
      return res.status(403).json({ error: 'Forbidden: your role does not allow this action' });
    }
    req.doc = doc;
    req.docRole = perm.role;
    next();
  };
}

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 } });
const vaultPath = (doc) => path.join(VAULT_DIR, doc.storage_name + '.enc');

// ---------- Auth routes ----------
const attempts = new Map(); // "user|ip" -> { count, until }
const DUMMY_HASH = C.hashPassword('dummy-password-for-timing'); // equalises timing for unknown users

app.post('/api/auth/login', (req, res) => {
  const username = String((req.body && req.body.username) || '').trim().slice(0, 50);
  const password = String((req.body && req.body.password) || '').slice(0, 200);
  const key = username.toLowerCase() + '|' + req.ip;
  const a = attempts.get(key) || { count: 0, until: 0 };

  if (a.until > Date.now()) {
    logEvent({ username, action: 'LOGIN_LOCKED', ip: req.ip, success: false, details: 'too many failures' });
    return res.status(429).json({ error: 'Too many failed attempts. Try again in a minute.' });
  }

  const u = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  const passOk = C.verifyPassword(password, u ? u.password_hash : DUMMY_HASH);

  if (!u || !passOk) {
    a.count++;
    if (a.count >= 5) { a.until = Date.now() + 60000; a.count = 0; }
    attempts.set(key, a);
    logEvent({ username, action: 'LOGIN_FAILURE', ip: req.ip, success: false, details: 'bad credentials' });
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  attempts.delete(key);
  const token = jwt.sign({ sub: u.id, username: u.username, role: u.role }, config.jwtSecret(),
    { algorithm: 'HS256', expiresIn: '1h' });
  res.cookie('token', token, { httpOnly: true, sameSite: 'strict', secure: false, maxAge: 3600000 });
  logEvent({ userId: u.id, username: u.username, action: 'LOGIN_SUCCESS', ip: req.ip, success: true });
  res.json({ id: u.id, username: u.username, role: u.role });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  audit(req, 'LOGOUT', true, null, null);
  res.clearCookie('token');
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => res.json(req.user));

// Used by the share dropdown. Returns only id + username.
app.get('/api/users', requireAuth, (req, res) => {
  res.json(db.prepare('SELECT id, username FROM users WHERE id != ? ORDER BY username').all(req.user.id));
});

// ---------- Admin: user management ----------
app.get('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  res.json(db.prepare('SELECT id, username, role, created_at FROM users ORDER BY id').all());
});

app.post('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  const { username, password, role } = req.body || {};
  if (!/^[a-zA-Z0-9_]{3,30}$/.test(String(username))) return res.status(400).json({ error: 'Username: 3-30 letters, digits, underscore' });
  if (typeof password !== 'string' || password.length < 8 || password.length > 100) return res.status(400).json({ error: 'Password must be 8-100 characters' });
  if (!['admin', 'user'].includes(role)) return res.status(400).json({ error: 'Role must be admin or user' });
  try {
    db.prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)')
      .run(username, C.hashPassword(password), role, now());
  } catch {
    return res.status(409).json({ error: 'Username already exists' });
  }
  audit(req, 'USER_CREATED', true, null, `new user ${username} role=${role}`);
  res.status(201).json({ ok: true });
});

// ---------- Documents ----------
app.get('/api/documents', requireAuth, (req, res) => {
  // Admin sees only documents they have a permission row for (least privilege).
  res.json(db.prepare(`
    SELECT d.id, d.original_name, d.size_bytes, d.version, d.updated_at, p.role AS my_role, u.username AS owner
    FROM permissions p
    JOIN documents d ON d.id = p.document_id
    JOIN users u ON u.id = d.owner_id
    WHERE p.user_id = ? ORDER BY d.updated_at DESC`).all(req.user.id));
});

app.post('/api/documents', requireAuth, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded (field name: file)' });
  const id = crypto.randomUUID();
  const storageName = crypto.randomUUID();
  const enc = C.encryptDocument(req.file.buffer, id);
  fs.writeFileSync(path.join(VAULT_DIR, storageName + '.enc'), enc.ciphertext);
  const t = now();
  db.transaction(() => {
    db.prepare(`INSERT INTO documents
      (id, owner_id, original_name, mime_type, size_bytes, storage_name, file_iv, file_tag,
       wrapped_dek, dek_iv, dek_tag, sha256, version, created_at, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1,?,?)`)
      .run(id, req.user.id, cleanName(req.file.originalname), 'application/octet-stream',
        req.file.size, storageName, enc.fileIv, enc.fileTag, enc.wrappedDek, enc.dekIv, enc.dekTag, enc.sha256, t, t);
    db.prepare('INSERT INTO permissions (document_id, user_id, role, granted_by, granted_at) VALUES (?,?,?,?,?)')
      .run(id, req.user.id, 'owner', req.user.id, t);
  })();
  audit(req, 'UPLOAD', true, id, `size=${req.file.size}`);
  res.status(201).json({ id });
});

app.get('/api/documents/:id/download', requireAuth, requireDocAccess('viewer'), (req, res) => {
  const d = req.doc;
  let ciphertext;
  try {
    ciphertext = fs.readFileSync(vaultPath(d));
  } catch {
    audit(req, 'DOWNLOAD_FAILED', false, d.id, 'vault file missing');
    return res.status(410).json({ error: 'Stored file is missing' });
  }
  let plaintext;
  try {
    plaintext = C.decryptDocument(ciphertext, d, d.id);
  } catch (e) {
    if (e instanceof C.IntegrityError) {
      audit(req, 'INTEGRITY_FAILURE', false, d.id, e.message);
      return res.status(409).json({ error: 'Integrity check FAILED: this document was modified outside the application.', detail: e.message });
    }
    throw e;
  }
  audit(req, 'DOWNLOAD', true, d.id, `as ${req.docRole}`);
  res.attachment(d.original_name);
  res.type('application/octet-stream'); // never let the browser render uploaded content
  res.send(plaintext);
});

// Checks integrity without sending the file.
app.get('/api/documents/:id/verify', requireAuth, requireDocAccess('viewer'), (req, res) => {
  const d = req.doc;
  try {
    C.decryptDocument(fs.readFileSync(vaultPath(d)), d, d.id);
    audit(req, 'VERIFY_DOCUMENT', true, d.id, 'intact');
    res.json({ intact: true });
  } catch (e) {
    audit(req, 'INTEGRITY_FAILURE', false, d.id, e.message);
    res.status(409).json({ intact: false, detail: e.message });
  }
});

app.put('/api/documents/:id', requireAuth, requireDocAccess('editor'), upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded (field name: file)' });
  const d = req.doc;
  const enc = C.encryptDocument(req.file.buffer, d.id); // fresh DEK + IV for the new version
  fs.writeFileSync(vaultPath(d), enc.ciphertext);
  db.prepare(`UPDATE documents SET size_bytes=?, file_iv=?, file_tag=?, wrapped_dek=?, dek_iv=?, dek_tag=?,
              sha256=?, version=version+1, updated_at=? WHERE id=?`)
    .run(req.file.size, enc.fileIv, enc.fileTag, enc.wrappedDek, enc.dekIv, enc.dekTag, enc.sha256, now(), d.id);
  audit(req, 'EDIT', true, d.id, `new version=${d.version + 1} size=${req.file.size}`);
  res.json({ ok: true, version: d.version + 1 });
});

app.delete('/api/documents/:id', requireAuth, requireDocAccess('owner'), (req, res) => {
  const d = req.doc;
  fs.rmSync(vaultPath(d), { force: true });
  db.prepare('DELETE FROM documents WHERE id = ?').run(d.id); // permissions cascade
  audit(req, 'DELETE', true, d.id, null);
  res.json({ ok: true });
});

// ---------- Sharing & revocation (owner only) ----------
app.get('/api/documents/:id/permissions', requireAuth, requireDocAccess('owner'), (req, res) => {
  res.json(db.prepare(`SELECT p.user_id, u.username, p.role, p.granted_at
    FROM permissions p JOIN users u ON u.id = p.user_id WHERE p.document_id = ? ORDER BY p.granted_at`).all(req.doc.id));
});

app.post('/api/documents/:id/share', requireAuth, requireDocAccess('owner'), (req, res) => {
  const { username, role } = req.body || {};
  if (!['viewer', 'editor'].includes(role)) return res.status(400).json({ error: 'Role must be viewer or editor' });
  const target = db.prepare('SELECT id, username FROM users WHERE username = ?').get(String(username || ''));
  if (!target) { audit(req, 'SHARE', false, req.doc.id, 'target user not found'); return res.status(404).json({ error: 'User not found' }); }
  if (target.id === req.user.id) return res.status(400).json({ error: 'You already own this document' });
  db.prepare(`INSERT INTO permissions (document_id, user_id, role, granted_by, granted_at) VALUES (?,?,?,?,?)
    ON CONFLICT(document_id, user_id) DO UPDATE SET role=excluded.role, granted_by=excluded.granted_by, granted_at=excluded.granted_at`)
    .run(req.doc.id, target.id, role, req.user.id, now());
  audit(req, 'SHARE', true, req.doc.id, `to=${target.username} role=${role}`);
  res.json({ ok: true });
});

app.delete('/api/documents/:id/share/:userId', requireAuth, requireDocAccess('owner'), (req, res) => {
  const uid = Number.parseInt(req.params.userId, 10);
  if (!Number.isInteger(uid)) return res.status(400).json({ error: 'Bad user id' });
  if (uid === req.user.id) return res.status(400).json({ error: 'Owner cannot revoke themselves' });
  const r = db.prepare('DELETE FROM permissions WHERE document_id = ? AND user_id = ?').run(req.doc.id, uid);
  if (r.changes === 0) return res.status(404).json({ error: 'That user has no access' });
  audit(req, 'REVOKE', true, req.doc.id, `user_id=${uid}`);
  res.json({ ok: true }); // takes effect on the very next request (live DB check)
});

// ---------- Audit (admin only) ----------
app.get('/api/audit', requireAuth, requireAdmin, (req, res) => {
  const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 200, 1), 1000);
  res.json(db.prepare(
    'SELECT id, ts, user_id, username, action, document_id, ip, success, details, prev_hash, entry_hash FROM audit_logs ORDER BY id DESC LIMIT ?'
  ).all(limit));
});

app.get('/api/audit/verify', requireAuth, requireAdmin, (req, res) => {
  const result = verifyChain();
  audit(req, 'AUDIT_VERIFY', result.valid, null, result.reason);
  res.json(result);
});

// ---------- Errors ----------
app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) {
    return res.status(err.code === 'LIMIT_FILE_SIZE' ? 413 : 400).json({ error: 'Upload error: ' + err.code });
  }
  console.error(err); // details stay on the server, never sent to the client
  res.status(500).json({ error: 'Internal server error' });
});

const port = config.port();
app.listen(port, '127.0.0.1', () => console.log(`SDMS running at http://localhost:${port}`));