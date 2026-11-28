(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  let me = null;
  let sharingDoc = null;
  let brokenId = null;

  // Build DOM safely: strings become text nodes, never HTML.
  function el(tag, attrs = {}, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'class') e.className = v;
      else if (k === 'onclick') e.addEventListener('click', v);
      else e.setAttribute(k, v);
    }
    for (const kid of kids) if (kid !== null && kid !== undefined && kid !== false) e.append(kid);
    return e;
  }

  function say(text, ok) {
    const m = $('msg');
    m.textContent = text;
    m.className = 'msg ' + (ok ? 'ok' : 'err');
    m.hidden = false;
    clearTimeout(say.t);
    say.t = setTimeout(() => { m.hidden = true; }, 9000);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, { credentials: 'same-origin', ...opts });
    let data = null;
    if ((res.headers.get('content-type') || '').includes('application/json')) data = await res.json();
    if (res.status === 401 && !path.includes('/auth/login')) showLogin();
    return { res, ok: res.ok, status: res.status, data };
  }
  const jsonOpts = (method, body) => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const errText = (r) => (r.data && r.data.error ? r.data.error + (r.data.detail ? ' | ' + r.data.detail : '') : 'HTTP ' + r.status);
  const fmtTime = (iso) => new Date(iso).toLocaleString();
  const fmtSize = (n) => (n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB');

  // ---------- views ----------
  function showLogin() {
    me = null;
    $('login-view').hidden = false;
    $('app-view').hidden = true;
    $('whoami').hidden = true;
  }

  async function showApp(user) {
    me = user;
    $('login-view').hidden = true;
    $('app-view').hidden = false;
    $('whoami').hidden = false;
    $('who-text').textContent = `${me.username} (${me.role})`;
    $('admin-card').hidden = me.role !== 'admin';
    $('share-card').hidden = true;
    await loadDocs();
    if (me.role === 'admin') await loadAudit();
  }

  // ---------- documents ----------
  async function loadDocs() {
    const r = await api('/api/documents');
    if (!r.ok) return;
    const tb = $('docs-table').querySelector('tbody');
    tb.replaceChildren();
    if (r.data.length === 0) {
      tb.append(el('tr', {}, el('td', { colspan: '7' }, 'No documents yet.')));
      return;
    }
    for (const d of r.data) {
      const canEdit = d.my_role === 'owner' || d.my_role === 'editor';
      const isOwner = d.my_role === 'owner';
      tb.append(el('tr', {},
        el('td', {}, d.original_name),
        el('td', {}, d.owner),
        el('td', {}, el('span', { class: 'tag ' + d.my_role }, d.my_role)),
        el('td', {}, fmtSize(d.size_bytes)),
        el('td', {}, String(d.version)),
        el('td', {}, fmtTime(d.updated_at)),
        el('td', { class: 'actions' },
          el('button', { class: 'btn small', onclick: () => download(d.id, d.original_name) }, 'Download'),
          el('button', { class: 'btn small', onclick: () => verifyDoc(d.id) }, 'Verify'),
          canEdit && el('button', { class: 'btn small', onclick: () => replaceFile(d) }, 'Replace'),
          isOwner && el('button', { class: 'btn small', onclick: () => openShare(d) }, 'Share'),
          isOwner && el('button', { class: 'btn small danger', onclick: () => deleteDoc(d) }, 'Delete')
        )
      ));
    }
  }

  async function download(id, name) {
    const r = await api(`/api/documents/${encodeURIComponent(id)}/download`);
    if (!r.ok) { say(`Download blocked (HTTP ${r.status}): ${errText(r)}`, false); return; }
    const url = URL.createObjectURL(await r.res.blob());
    const a = el('a', { href: url, download: name || 'document' });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    say(`Downloaded "${name || id}" (integrity verified)`, true);
  }

  async function verifyDoc(id) {
    const r = await api(`/api/documents/${encodeURIComponent(id)}/verify`);
    if (r.ok) say('Integrity check PASSED: document is unmodified.', true);
    else say(`Verify failed (HTTP ${r.status}): ${errText(r)}`, false);
    if (me && me.role === 'admin') loadAudit();
  }

  function replaceFile(d) {
    const inp = el('input', { type: 'file' });
    inp.addEventListener('change', async () => {
      if (!inp.files[0]) return;
      const fd = new FormData();
      fd.append('file', inp.files[0]);
      const r = await api(`/api/documents/${encodeURIComponent(d.id)}`, { method: 'PUT', body: fd });
      if (r.ok) say(`"${d.original_name}" updated to version ${r.data.version}`, true);
      else say(`Edit blocked (HTTP ${r.status}): ${errText(r)}`, false);
      loadDocs();
    });
    inp.click();
  }

  async function deleteDoc(d) {
    if (!confirm(`Permanently delete "${d.original_name}"?`)) return;
    const r = await api(`/api/documents/${encodeURIComponent(d.id)}`, { method: 'DELETE' });
    if (r.ok) say('Document deleted.', true);
    else say(`Delete blocked (HTTP ${r.status}): ${errText(r)}`, false);
    if (sharingDoc && sharingDoc.id === d.id) $('share-card').hidden = true;
    loadDocs();
  }

  // ---------- sharing ----------
  async function openShare(d) {
    sharingDoc = d;
    $('share-title').textContent = d.original_name;
    const u = await api('/api/users');
    const sel = $('share-user');
    sel.replaceChildren();
    if (u.ok) for (const x of u.data) sel.append(el('option', { value: x.username }, x.username));
    $('share-card').hidden = false;
    await loadPerms();
  }

  async function loadPerms() {
    if (!sharingDoc) return;
    const r = await api(`/api/documents/${encodeURIComponent(sharingDoc.id)}/permissions`);
    const tb = $('perm-table').querySelector('tbody');
    tb.replaceChildren();
    if (!r.ok) { say(`Cannot list permissions: ${errText(r)}`, false); return; }
    for (const p of r.data) {
      tb.append(el('tr', {},
        el('td', {}, p.username),
        el('td', {}, el('span', { class: 'tag ' + p.role }, p.role)),
        el('td', {}, fmtTime(p.granted_at)),
        el('td', {}, p.role !== 'owner' && el('button', { class: 'btn small danger', onclick: () => revoke(p) }, 'Revoke'))
      ));
    }
  }

  async function revoke(p) {
    const r = await api(`/api/documents/${encodeURIComponent(sharingDoc.id)}/share/${p.user_id}`, { method: 'DELETE' });
    if (r.ok) say(`Access revoked for ${p.username}. Effective immediately.`, true);
    else say(`Revoke failed: ${errText(r)}`, false);
    loadPerms();
  }

  // ---------- audit (admin) ----------
  async function loadAudit() {
    const r = await api('/api/audit?limit=300');
    if (!r.ok) return;
    const tb = $('audit-table').querySelector('tbody');
    tb.replaceChildren();
    for (const a of r.data) {
      const cls = a.id === brokenId ? 'broken' : a.success ? '' : 'fail';
      tb.append(el('tr', { class: cls },
        el('td', {}, String(a.id)),
        el('td', {}, fmtTime(a.ts)),
        el('td', {}, a.username || '-'),
        el('td', {}, a.action),
        el('td', { title: a.document_id || '' }, a.document_id ? a.document_id.slice(0, 8) : '-'),
        el('td', {}, a.ip || '-'),
        el('td', { class: a.success ? 'ok-text' : 'fail-text' }, a.success ? 'OK' : 'FAIL'),
        el('td', {}, a.details || '')
      ));
    }
  }

  async function verifyAudit() {
    const r = await api('/api/audit/verify');
    const box = $('audit-result');
    if (!r.ok) { say(`Audit verify failed: ${errText(r)}`, false); return; }
    brokenId = r.data.valid ? null : r.data.brokenAtId;
    box.hidden = false;
    box.className = 'msg ' + (r.data.valid ? 'ok' : 'err');
    box.textContent = r.data.valid
      ? `CHAIN VALID: ${r.data.checked} entries checked. ${r.data.reason}`
      : `TAMPERING DETECTED at log row id ${r.data.brokenAtId}. ${r.data.reason}`;
    await loadAudit();
  }

  // ---------- events ----------
  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const r = await api('/api/auth/login', jsonOpts('POST', { username: $('login-user').value, password: $('login-pass').value }));
    $('login-pass').value = '';
    if (r.ok) { $('msg').hidden = true; showApp(r.data); }
    else say(errText(r), false);
  });

  $('logout-btn').addEventListener('click', async () => {
    await api('/api/auth/logout', { method: 'POST' });
    showLogin();
    say('Logged out.', true);
  });

  $('upload-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = $('upload-file').files[0];
    if (!f) return;
    const fd = new FormData();
    fd.append('file', f);
    const r = await api('/api/documents', { method: 'POST', body: fd });
    if (r.ok) { say(`Uploaded and encrypted "${f.name}". Document ID: ${r.data.id}`, true); $('upload-form').reset(); loadDocs(); }
    else say(`Upload failed: ${errText(r)}`, false);
  });

  $('share-btn').addEventListener('click', async () => {
    const username = $('share-user').value;
    if (!username) { say('No other users to share with.', false); return; }
    const r = await api(`/api/documents/${encodeURIComponent(sharingDoc.id)}/share`, jsonOpts('POST', { username, role: $('share-role').value }));
    if (r.ok) say(`Shared with ${username} as ${$('share-role').value}.`, true);
    else say(`Share failed: ${errText(r)}`, false);
    loadPerms();
  });
  $('share-close').addEventListener('click', () => { $('share-card').hidden = true; sharingDoc = null; });

  $('idor-download').addEventListener('click', () => {
    const id = $('idor-id').value.trim();
    if (id) download(id, 'downloaded-by-id');
  });
  $('idor-verify').addEventListener('click', () => {
    const id = $('idor-id').value.trim();
    if (id) verifyDoc(id);
  });

  $('newuser-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const r = await api('/api/admin/users', jsonOpts('POST', { username: $('nu-name').value, password: $('nu-pass').value, role: $('nu-role').value }));
    if (r.ok) { say('User created.', true); $('newuser-form').reset(); loadAudit(); }
    else say(`Create user failed: ${errText(r)}`, false);
  });

  $('audit-refresh').addEventListener('click', loadAudit);
  $('audit-verify').addEventListener('click', verifyAudit);

  // ---------- start ----------
  (async () => {
    const r = await api('/api/auth/me');
    if (r.ok) showApp(r.data); else showLogin();
  })();
})();