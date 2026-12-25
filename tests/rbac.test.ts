/** Role-based access, employee accounts and incident handling against a real server in a temporary folder. */
import { spawn, ChildProcess } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const root = process.cwd();
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rbac-test-'));
for (const name of ['public', 'node_modules']) fs.symlinkSync(path.join(root, name), path.join(dir, name), 'junction');
const port = 4700 + Math.floor(Math.random() * 500);
const base = `http://127.0.0.1:${port}`;
let server: ChildProcess;

let passed = 0;
let failed = 0;
const check = (ok: boolean, label: string, extra = '') => {
  ok ? passed++ : failed++;
  console.log(`  [${ok ? 'PASS' : 'FAIL'}] ${label}${!ok && extra ? ` -> ${extra}` : ''}`);
};

async function call(p: string, opts: { token?: string; body?: unknown; method?: string; headers?: Record<string, string> } = {}) {
  const method = opts.method || (opts.body === undefined ? 'GET' : 'POST');
  const res = await fetch(base + p, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(opts.token ? { Cookie: `sentinel_session=${opts.token}` } : {}),
      ...opts.headers,
    },
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  });
  const text = method === 'HEAD' || p.includes('/map/stream') ? '' : await res.text();
  let json: any = null;
  try { json = JSON.parse(text); } catch {}
  const token = /sentinel_session=([^;]*)/.exec(res.headers.get('set-cookie') || '')?.[1] || '';
  return { status: res.status, json, text, token };
}

async function startServer() {
  server = spawn(process.execPath, ['--import', import.meta.resolve('tsx'), path.join(root, 'server.ts')], {
    cwd: dir,
    env: { ...process.env, PORT: String(port), NODE_ENV: 'production', ADMIN_PASSCODE: '', HOST: '127.0.0.1' },
    stdio: 'ignore',
  });
  for (let i = 0; i < 150; i++) {
    try { if ((await call('/api/health')).status === 200) return; } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('server did not start');
}
const stopServer = async () => {
  await new Promise((r) => setTimeout(r, 1600)); // let debounced database writes reach disk
  const closed = new Promise((r) => server.once('exit', r));
  server.kill();
  await closed;
};

/** Every API route registered in server.ts, so new routes are covered automatically. */
function declaredRoutes(): { method: 'GET' | 'POST' | 'DELETE'; path: string }[] {
  const source = fs.readFileSync(path.join(root, 'server.ts'), 'utf8');
  const routes: { method: any; path: string }[] = [];
  for (const m of source.matchAll(/registerRoute\(\s*'(get|post|delete)',\s*'([^']+)'/g)) routes.push({ method: m[1].toUpperCase(), path: `/api${m[2]}` });
  for (const m of source.matchAll(/^\s*app\.(get|post|delete|put|patch)\(\s*'(\/[^']*)'/gm)) routes.push({ method: m[1].toUpperCase(), path: m[2] });
  return routes;
}

/** The complete set of routes an employee may reach, written out independently of the server's list. */
const EMPLOYEE_EXPECTED = new Set([
  'GET /api/dashboard/stats', 'GET /api/simulation/status', 'GET /api/monitoring/interfaces', 'GET /api/traffic',
  'GET /api/ips/blacklist', 'GET /api/security/ids/events', 'GET /api/alerts', 'POST /api/alerts/:id/ack',
  'GET /api/incidents', 'GET /api/incidents/:id/history', 'POST /api/incidents/:id/status', 'POST /api/incidents/:id/notes',
  'GET /api/reports/data', 'POST /api/reports/download-log', 'GET /api/auth/my-activity', 'POST /api/auth/change-password',
]);
const PUBLIC_EXPECTED = new Set([
  'GET /api/health', 'GET /api/auth/status', 'POST /api/auth/login', 'POST /api/auth/employee/login',
  'POST /api/auth/logout', 'POST /api/auth/setup',
]);

try {
  await startServer();
  const adminCreds = { username: 'admin', password: 'AdminPass123!' };
  const setup = await call('/api/auth/setup', { body: adminCreds });
  const admin = setup.token;
  check(setup.status === 200 && Boolean(admin), 'first-run administrator setup still works');
  check((await call('/api/auth/login', { body: adminCreds })).status === 200, 'administrator sign-in still works');

  console.log('Employee accounts');
  const newEmployee = (employeeId: string, username: string, role: string) =>
    call('/api/employees', { token: admin, body: { employeeId, username, role, displayName: username } });
  const op = await newEmployee('EMP-001', 'operator1', 'SECURITY_OPERATOR');
  const an = await newEmployee('EMP-002', 'analyst1', 'ANALYST');
  check(op.status === 200 && an.status === 200, 'administrator creates both employee roles', op.text);
  const opId = op.json.employee.id;
  const temp: string = op.json.temporaryPassword;
  check(temp.length >= 16 && temp !== an.json.temporaryPassword, 'temporary passwords are long and distinct');
  check(!('passwordHash' in op.json.employee) && !('salt' in op.json.employee), 'API never returns hash or salt');
  check((await newEmployee('EMP-009', 'boss', 'SUPER_ADMIN')).status === 400, 'cannot create an employee with SUPER_ADMIN role');
  check((await newEmployee('EMP-003', 'admin', 'ANALYST')).status === 400, 'cannot reuse the administrator username');
  check((await newEmployee('emp-001', 'other', 'ANALYST')).status === 400, 'employee IDs are unique (case-insensitive)');
  check((await newEmployee('EMP-004', 'OPERATOR1', 'ANALYST')).status === 400, 'usernames are unique (case-insensitive)');
  const dbBytes = fs.readFileSync(path.join(dir, 'data', 'ddos_detection.sqlite')).toString('latin1');
  check(dbBytes.includes('operator1') && !dbBytes.includes(temp), 'account is on disk and the password is not stored in plaintext');

  console.log('Sign-in and first login');
  check((await call('/api/auth/login', { body: { username: 'operator1', password: temp } })).status === 401, 'employee cannot use the administrator sign-in');
  check((await call('/api/auth/employee/login', { body: adminCreds })).status === 401, 'administrator cannot use the employee sign-in');
  check((await call('/api/auth/employee/login', { body: { username: 'operator1', password: 'wrong-password' } })).status === 401, 'wrong password is refused');
  check((await call('/api/auth/employee/login', { body: { username: 'nobody', password: 'wrong-password' } })).status === 401, 'unknown user is refused');
  const first = await call('/api/auth/employee/login', { body: { username: 'operator1', password: temp, role: 'SUPER_ADMIN' } });
  check(first.status === 200 && first.json.session.mustChangePassword === true && first.json.session.user.role === 'SECURITY_OPERATOR', 'temporary password signs in with the stored role only');
  check(!first.text.includes('SEC-'), 'session token is only sent as a cookie');
  const blocked = await call('/api/dashboard/stats', { token: first.token });
  check(blocked.status === 403 && blocked.json.code === 'PASSWORD_CHANGE_REQUIRED', 'nothing is available before the password change');
  check((await call('/api/incidents', { token: first.token })).status === 403, 'incidents are blocked before the password change');
  const change = (token: string, currentPassword: string, newPassword: string) =>
    call('/api/auth/change-password', { token, body: { currentPassword, newPassword, username: 'admin' } });
  check((await change(first.token, temp, temp)).status === 400, 'new password must differ from the temporary one');
  check((await change(first.token, temp, 'short')).status === 400, 'short password is refused');
  const opPassword = 'OperatorPass#1';
  check((await change(first.token, temp, opPassword)).status === 200, 'employee changes the temporary password');
  check((await call('/api/auth/status', { token: first.token })).json.isAuthenticated === false, 'session is revoked after the change');
  const opLogin = await call('/api/auth/employee/login', { body: { username: 'operator1', password: opPassword } });
  const opToken = opLogin.token;
  check(opLogin.status === 200 && opLogin.json.session.mustChangePassword === false, 'sign-in with the new password');
  check((await call('/api/auth/login', { body: adminCreds })).status === 200, 'a client-supplied username cannot change the administrator password');

  const anFirst = await call('/api/auth/employee/login', { body: { username: 'analyst1', password: an.json.temporaryPassword } });
  await change(anFirst.token, an.json.temporaryPassword, 'AnalystPass#1');
  const anToken = (await call('/api/auth/employee/login', { body: { username: 'analyst1', password: 'AnalystPass#1' } })).token;

  console.log('Permitted employee operations');
  await call('/.env'); // honeypot probe: produces one genuine alert
  await new Promise((r) => setTimeout(r, 300));
  for (const [role, token] of [['operator', opToken], ['analyst', anToken]]) {
    for (const p of ['/api/dashboard/stats', '/api/simulation/status', '/api/monitoring/interfaces', '/api/traffic', '/api/ips/blacklist',
      '/api/security/ids/events', '/api/alerts', '/api/incidents', '/api/reports/data', '/api/auth/my-activity']) {
      const r = await call(p, { token });
      check(r.status === 200, `${role} can read ${p}`, `${r.status} ${r.text.slice(0, 120)}`);
    }
  }
  check((await call('/api/dashboard/stats', { headers: { Authorization: `Bearer ${opToken}` } })).status === 200, 'bearer token works for employees');
  const report = await call('/api/reports/data', { token: opToken });
  check(report.json.datasets.length === 0 && report.json.modelVersions.length === 0, 'employee report omits dataset and model data');
  check((await call('/api/reports/data', { token: admin })).json.datasets.length > 0, 'administrator report keeps dataset data');
  check((await call('/api/reports/download-log', { token: opToken, body: { format: 'PDF' } })).status === 200, 'report download is recorded');

  console.log('Incident management');
  const alerts = (await call('/api/incidents', { token: opToken })).json.incidents;
  check(alerts.length > 0 && alerts[0].status === 'NEW', 'a real alert appears as a NEW incident');
  const id = alerts[0].id;
  const firewallState = async () =>
    JSON.stringify([
      (await call('/api/firewall/rules', { token: admin })).json,
      (await call('/api/ips/blacklist', { token: admin })).json.records,
    ]);
  const before = await firewallState();
  const ack = await call(`/api/alerts/${id}/ack`, { token: opToken, body: {} });
  check(ack.status === 200 && ack.json.incident.status === 'ACKNOWLEDGED', 'employee acknowledges an alert');
  for (const status of ['INVESTIGATING', 'RESOLVED', 'NEW', 'ACKNOWLEDGED']) {
    const r = await call(`/api/incidents/${id}/status`, { token: anToken, body: { status } });
    check(r.status === 200 && r.json.incident.status === status, `analyst sets status ${status}`, r.text);
  }
  const payload = "Attacker sent ' OR 1=1 -- and UNION SELECT * FROM users; <script>x</script>";
  const noted = await call(`/api/incidents/${id}/notes`, { token: opToken, body: { note: payload, status: 'RESOLVED', action: 'BLOCK' } });
  check(noted.status === 200 && noted.json.incident.status === 'ACKNOWLEDGED', 'note quoting an attack payload is accepted without changing status', noted.text);
  const history = (await call(`/api/incidents/${id}/history`, { token: opToken })).json.updates;
  check(history[0].note === payload && history[0].employeeId === 'EMP-001' && history[0].username === 'operator1' && history[0].timestamp > 0 && history[0].action === 'NOTE', 'history stores employee ID, username, time, action and note');
  check(history.some((u: any) => u.employeeId === 'EMP-002' && u.action === 'STATUS_CHANGE'), 'history attributes each change to its author');
  check((await call(`/api/incidents/${id}/status`, { token: opToken, body: { status: 'BLOCKED' } })).status === 400, 'unknown status is refused');
  check((await call(`/api/incidents/${id}/notes`, { token: opToken, body: { note: '  ' } })).status === 400, 'empty note is refused');
  check((await call(`/api/incidents/${id}/notes`, { token: opToken, body: { note: 'x'.repeat(2001) } })).status === 400, 'oversized note is refused');
  check((await call('/api/incidents/does-not-exist/status', { token: opToken, body: { status: 'RESOLVED' } })).status === 404, 'unknown incident is refused');
  check((await firewallState()) === before, 'incident actions leave firewall rules and block list unchanged');
  check((await call(`/api/incidents/${id}/status`, { token: opToken, body: { status: 'INVESTIGATING' }, headers: { Origin: 'http://evil.example' } })).status === 403, 'cross-origin incident change is refused');
  check((await call(`/api/incidents/${id}/status`, { body: { status: 'RESOLVED' } })).status === 401, 'anonymous incident change is refused');
  check((await call(`/api/incidents/${id}/status`, { token: admin, body: { status: 'INVESTIGATING' } })).status === 200, 'administrator can update incidents');

  console.log('Blocked IPs and redaction');
  const blockRes = await call('/api/ips/kill', { token: admin, body: { ip: '203.0.113.77', reason: 'test block' } });
  check(blockRes.status === 200, 'administrator can block an address', blockRes.text);
  const list = await call('/api/ips/blacklist', { token: opToken });
  check(list.text.includes('203.0.113.77'), 'employee sees the blocked address');
  check(!/"(unmaskedRealIp|firewallRule|command)"/.test(list.text + (await call('/api/reports/data', { token: opToken })).text), 'unmasked addresses and firewall commands are withheld from employees');

  console.log('Direct requests to every administrator route');
  const routes = declaredRoutes();
  check(routes.length > 80, `route inventory found ${routes.length} routes`);
  const stateBefore = await firewallState();
  const settingsBefore = (await call('/api/settings', { token: admin })).text;
  const leaks: string[] = [];
  let denied = 0;
  for (const r of routes) {
    const key = `${r.method} ${r.path}`;
    if (EMPLOYEE_EXPECTED.has(key) || PUBLIC_EXPECTED.has(key)) continue;
    const concrete = r.path.replace(/:[A-Za-z]+/g, '203.0.113.77');
    for (const token of [opToken, anToken]) {
      for (const p of [concrete, `${concrete.toUpperCase()}/`]) {
        const res = await call(p, { token, method: r.method, body: r.method === 'GET' ? undefined : { ip: '203.0.113.77', active: false } });
        res.status === 403 ? denied++ : leaks.push(`${r.method} ${p} => ${res.status}`);
      }
    }
  }
  check(leaks.length === 0, `${denied} direct employee requests to administrator routes returned 403`, leaks.slice(0, 8).join('; '));
  check((await call('/antivirus/scan-file', { body: {} })).status !== 200, 'the unprotected antivirus upload alias is gone');
  for (const p of ['/api/employees', '/api/audit-logs', '/api/auth/audit-logs', '/api/system/backup', '/api/system/export-zip']) {
    check((await call(p, { token: opToken, method: 'HEAD' })).status === 403, `HEAD ${p} is refused`);
  }
  check((await firewallState()) === stateBefore, 'firewall state unchanged after the denied requests');
  check((await call('/api/settings', { token: admin })).text === settingsBefore, 'settings unchanged after the denied requests');

  console.log('Administrator keeps access');
  for (const p of ['/api/audit-logs', '/api/settings', '/api/firewall/rules', '/api/dataset/info', '/api/model/status', '/api/security/investigations', '/api/employees', '/api/employees/activity', '/api/system/migrations']) {
    check((await call(p, { token: admin })).status === 200, `administrator can read ${p}`);
  }
  check((await call('/api/ips/release', { token: admin, body: { ip: '203.0.113.77' } })).status === 200, 'administrator can release an address');
  check((await call('/api/simulation/stop', { token: admin, body: {} })).status === 200, 'administrator can control the simulation');
  check((await call('/api/model/reset', { token: admin, body: { clearDb: true } })).status === 200, 'administrator can reset telemetry');
  check((await call('/api/employees', { token: admin })).json.employees.length === 2, 'telemetry reset keeps employee accounts');

  console.log('Account control');
  await call(`/api/employees/${opId}/role`, { token: admin, body: { role: 'ANALYST' } });
  check((await call('/api/auth/status', { token: opToken })).json.role === 'ANALYST', 'role change applies to the open session');
  check((await call(`/api/employees/${opId}/role`, { token: admin, body: { role: 'SUPER_ADMIN' } })).status === 400, 'role cannot be raised to SUPER_ADMIN');
  check((await call(`/api/employees/${opId}/status`, { token: admin, body: { active: false } })).status === 200, 'administrator deactivates an employee');
  check((await call('/api/dashboard/stats', { token: opToken })).status === 401, 'deactivation ends the open session');
  const disabled = await call('/api/auth/employee/login', { body: { username: 'operator1', password: opPassword } });
  check(disabled.status === 401 && /deactivated/i.test(disabled.json.error), 'deactivated employee cannot sign in');
  await call(`/api/employees/${opId}/status`, { token: admin, body: { active: true } });
  check((await call('/api/dashboard/stats', { token: opToken })).status === 401, 'reactivation does not revive the old session');
  const again = await call('/api/auth/employee/login', { body: { username: 'operator1', password: opPassword } });
  check(again.status === 200, 'reactivated employee can sign in');
  const reset = await call(`/api/employees/${opId}/reset-password`, { token: admin, body: {} });
  check(reset.status === 200 && Boolean(reset.json.temporaryPassword), 'administrator resets a password');
  check((await call('/api/dashboard/stats', { token: again.token })).status === 401, 'reset ends the open session');
  check((await call('/api/auth/employee/login', { body: { username: 'operator1', password: opPassword } })).status === 401, 'old password no longer works');
  const afterReset = await call('/api/auth/employee/login', { body: { username: 'operator1', password: reset.json.temporaryPassword } });
  check(afterReset.json?.session?.mustChangePassword === true, 'reset password must be changed again');

  console.log('Logout');
  await call('/api/auth/logout', { token: anToken, body: {} });
  check((await call('/api/dashboard/stats', { token: anToken })).status === 401, 'logged-out employee session cannot be reused');

  console.log('Application restart');
  const activityBefore = (await call('/api/employees/activity?limit=1000', { token: admin })).json.activity;
  for (const action of ['LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGOUT', 'PASSWORD_CHANGE', 'PASSWORD_RESET', 'ACCOUNT_DEACTIVATED', 'ROLE_CHANGED', 'INCIDENT_ACKNOWLEDGED', 'INCIDENT_NOTE_ADDED', 'REPORT_DOWNLOADED', 'ACCESS_DENIED']) {
    check(activityBefore.some((a: any) => a.action === action), `activity history contains ${action}`);
  }
  await stopServer();
  await startServer();
  check((await call('/api/employees', { token: admin })).status === 401, 'sessions do not survive a restart');
  const admin2 = (await call('/api/auth/login', { body: adminCreds })).token;
  check(Boolean(admin2), 'administrator signs in after restart');
  check((await call('/api/employees', { token: admin2 })).json.employees.length === 2, 'employee accounts survive a restart');
  const an2 = await call('/api/auth/employee/login', { body: { username: 'analyst1', password: 'AnalystPass#1' } });
  check(an2.status === 200 && an2.json.session.mustChangePassword === false, 'employee password survives a restart');
  const kept = (await call(`/api/incidents/${id}/history`, { token: an2.token })).json;
  check(kept.incident.status === 'INVESTIGATING' && kept.updates.some((u: any) => u.note === payload), 'incident status and notes survive a restart');
  const activityAfter = (await call('/api/employees/activity?limit=1000', { token: admin2 })).json.activity;
  check(activityAfter.length >= activityBefore.length, 'activity history survives a restart');
  check((await call('/api/system/migrations', { token: admin2 })).json.migrations.some((m: any) => m.version === 6), 'schema migration 6 is recorded');

  console.log('Lockout and rate limiting');
  let last = '';
  for (let i = 0; i < 5; i++) last = (await call('/api/auth/employee/login', { body: { username: 'analyst1', password: 'nope-nope' } })).json.error;
  check(/locked/i.test(last), 'five failures lock the employee sign-in');
  check((await call('/api/auth/employee/login', { body: { username: 'analyst1', password: 'AnalystPass#1' } })).status === 401, 'correct password is refused while locked');
  let limited = false;
  for (let i = 0; i < 25 && !limited; i++) limited = (await call('/api/auth/employee/login', { body: { username: `u${i}`, password: 'nope-nope' } })).status === 429;
  check(limited, 'employee sign-in is rate limited');
  await stopServer();

  console.log('Session expiry');
  const { AuthService } = await import('../src/backend/authService.ts');
  const { SQLiteService } = await import('../src/backend/db.ts');
  process.chdir(dir);
  delete process.env.ADMIN_PASSCODE;
  const db = new SQLiteService(path.join(dir, 'data'));
  await db.initialize();
  const auth = new AuthService();
  auth.attachEmployeeStore(db);
  const made = auth.createEmployee({ employeeId: 'EMP-100', username: 'expiry', role: 'ANALYST' }, 'admin');
  if (made.success === false) throw new Error(made.error);
  const employeeSession = auth.employeeLogin('expiry', made.temporaryPassword).session!;
  const adminSession = auth.login(adminCreds.username, adminCreds.password).session!;
  check(Boolean(auth.getSession(employeeSession.token)) && Boolean(auth.getSession(adminSession.token)), 'fresh sessions are valid');
  const realNow = Date.now;
  Date.now = () => realNow() + 12 * 3600 * 1000 + 1000;
  check(auth.getSession(employeeSession.token) === null && auth.getSession(adminSession.token) === null, 'both session types expire after 12 hours');
  Date.now = realNow;
  db.close();
} catch (err) {
  failed++;
  console.error(err);
} finally {
  server!?.kill();
  process.chdir(root);
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
}
console.log(`\nRole-Based Access Tests Completed: ${passed} passed, ${failed} failed.`);
process.exit(failed ? 1 : 0);
