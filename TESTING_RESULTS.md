# Testing results (Linux, Node 22)

## Latest run (2 December 2026, fresh unzip)

| Check | Result |
| --- | --- |
| `npm install` | Succeeded |
| `npm audit` | 0 vulnerabilities reported |
| `npm run lint` (type check) | Passed |
| `npm test` | 270 passed, 0 failed |
| `npm run build` | Passed (existing warning: a bundle is larger than 500 kB) |
| `npm start` | Health endpoint 200; anonymous employee list 401 |
| `npm run dev` | Setup screen served; database and backend source returned 404 |

Earlier checks, not repeated on 2 December (30 November and 1 December): three further `npm test` runs all passed, and
upgrading the database from the first uploaded project left 14,252 existing rows unchanged and added 4 tables.

| Suite | Passed |
| --- | --- |
| ML | 20 |
| Security | 19 |
| Advanced security | 33 |
| Distributed RL | 22 |
| Global attack map | 23 |
| Access control | 27 |
| Role-based access (new, `tests/rbac.test.ts`) | 126 |

The new suite covers both logins, forced password change, every employee read route, incident actions,
403 responses from every administrator route declared in `server.ts` (both employee roles), account
deactivation and reset, logout, 12-hour expiry, lockout, rate limiting, restart persistence, and
administrator access.

## Browser check (Chromium, 2 December 2026, production server, fresh unzip)

Sign-in opens first (administrator and employee tabs). Account creation, first-login password change,
19 administrator pages and 10 employee pages, live alert pop-up, acknowledge, note, status change, CSV and PDF
downloads, deactivation, reactivation and logout worked. None of the employee pages showed an administrator
action button. The only console errors were the expected 401 responses in the employee tab after deactivation.
The sidebar has no "Attack Classification" entry. No horizontal scrolling at 390 px width.

## Not tested

Real phones, Safari and Firefox, smoothness on real graphics hardware, Windows, load, and real
operating-system firewall enforcement.

## Existing behaviour not changed by this work

- With an untrained model, alerts titled "LOW: BENIGN" (50% confidence) are raised and appear as incidents.
- The administrator sign-in audit log is held in memory and is cleared by a restart. Employee activity is stored.
- One Distributed DDQN test compares random training results. It failed once in 15 earlier runs and passed in all runs above.
