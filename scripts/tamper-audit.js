const { db } = require('../src/db');
const [action, idStr] = process.argv.slice(2);
const id = Number(idStr);
if (!['edit', 'delete'].includes(action) || !Number.isInteger(id)) {
  console.log('Usage: node scripts/tamper-audit.js edit|delete <id>');
  process.exit(1);
}
const r = action === 'edit'
  ? db.prepare("UPDATE audit_logs SET username='nobody', success=1 WHERE id=?").run(id)
  : db.prepare('DELETE FROM audit_logs WHERE id=?').run(id);
console.log(`${action} on row ${id}: ${r.changes} row(s) changed`);