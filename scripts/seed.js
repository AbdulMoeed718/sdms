const C = require('../src/crypto');
const { db } = require('../src/db');
const { logEvent } = require('../src/audit');

// TEST ACCOUNTS ONLY. These are demo passwords, not real secrets.
const users = [
  ['admin', 'Admin@12345', 'admin'],
  ['alice', 'Alice@12345', 'user'],
  ['bob', 'Bob@12345', 'user'],
];

for (const [username, password, role] of users) {
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) {
    console.log(`skip: ${username} already exists`);
    continue;
  }
  db.prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)')
    .run(username, C.hashPassword(password), role, new Date().toISOString());
  logEvent({ username: 'seed-script', action: 'USER_CREATED', success: true, details: `seeded ${username} role=${role}` });
  console.log(`created: ${username} (${role})`);
}