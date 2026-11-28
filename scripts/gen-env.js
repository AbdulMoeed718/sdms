const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const target = path.join(__dirname, '..', '.env');
if (fs.existsSync(target)) {
  console.log('.env already exists. Delete it first if you really want new secrets.');
  console.log('WARNING: new KEK_HEX means old encrypted files can never be decrypted.');
  process.exit(1);
}
const hex = () => crypto.randomBytes(32).toString('hex');
fs.writeFileSync(
  target,
  `PORT=3000\nJWT_SECRET=${crypto.randomBytes(48).toString('hex')}\nKEK_HEX=${hex()}\nAUDIT_KEY=${hex()}\n`
);
console.log('.env created with fresh random secrets.');