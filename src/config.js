const path = require('node:path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

function hexKey(name) {
  const v = process.env[name];
  if (!v || !/^[0-9a-fA-F]{64}$/.test(v)) {
    throw new Error(`${name} must be 64 hex characters. Run: node scripts/gen-env.js`);
  }
  return Buffer.from(v, 'hex'); // 32 bytes = 256 bits
}

module.exports = {
  kek: () => hexKey('KEK_HEX'),
  auditKey: () => hexKey('AUDIT_KEY'),
  jwtSecret: () => {
    const v = process.env.JWT_SECRET;
    if (!v || v.length < 32) throw new Error('JWT_SECRET missing or too short. Run: node scripts/gen-env.js');
    return v;
  },
  port: () => Number(process.env.PORT) || 3000,
};