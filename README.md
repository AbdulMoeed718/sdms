# SDMS: Secure Document Management System
CS3002 Information Security semester project, FAST-NUCES Chiniot-Faisalabad.

## What it does
Encrypted document storage (AES-256-GCM envelope encryption), role- and document-level access control, sharing with instant revocation, and a tamper-evident audit log.

## Requirements
Node.js 20 or 22 (LTS). Windows, macOS or Linux.

## Setup
```
npm install
node scripts/gen-env.js
npm run seed
npm start
```
Open http://localhost:3000

## Test accounts (demo data only, no real secrets)
| User | Password | Role |
|---|---|---|
| admin | Admin@12345 | admin |
| alice | Alice@12345 | user |
| bob | Bob@12345 | user |

## Verify the build
- `npm run selftest` runs crypto and audit unit checks on a temporary database.
- With the server running: `node scripts/adversarial-tests.js` runs the 7 attack scenarios (expect 23 passed, 0 failed).
- `node scripts/tamper-audit.js edit|delete <id>` simulates audit tampering. Then use "Verify audit chain" as admin.

## Structure
server.js (routes), src/ (config, db, crypto, audit), public/ (frontend), scripts/, vault/ (ciphertext), data/ (SQLite).

## Security notes
- Secrets live only in `.env` (git-ignored). Losing `KEK_HEX` makes all documents unrecoverable.
- Server binds to 127.0.0.1 only. Use HTTPS and `secure` cookies in any real deployment.
- Admins can manage users and audit logs but cannot read users' documents.
- Known limitations are documented in the report (server-side crypto, no MFA, copies already downloaded).

## Credits
Node.js, Express, better-sqlite3, jsonwebtoken, cookie-parser, multer, dotenv. Built as a learning project with AI assistance, reviewed by the team.