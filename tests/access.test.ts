/** End-to-end access-control checks against a real server instance in a temporary folder. */
import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const root = process.cwd();
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'access-test-'));
for (const name of ['public', 'node_modules']) fs.symlinkSync(path.join(root, name), path.join(dir, name), 'junction');
const port = 4100 + Math.floor(Math.random() * 500);
const base = `http://127.0.0.1:${port}`;
const server = spawn(process.execPath, ['--import', import.meta.resolve('tsx'), path.join(root, 'server.ts')], {
  cwd: dir,
  env: { ...process.env, PORT: String(port), NODE_ENV: 'production', ADMIN_PASSCODE: '', HOST: '127.0.0.1' },
  stdio: 'ignore',
});

let passed = 0;
let failed = 0;
const check = (ok: boolean, label: string) => {
  ok ? passed++ : failed++;
  console.log(`  [${ok ? 'PASS' : 'FAIL'}] ${label}`);
};
const call = (p: string, body?: unknown, headers: Record<string, string> = {}) =>
  fetch(base + p, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
const startServer = async () => {
  for (let i = 0; i < 100; i++) {
    try { if ((await call('/api/health')).ok) return; } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('server did not start');
};

try {
  await startServer();
  for (const p of ['/api/audit-logs', '/api/system/export-zip', '/api/system/backup', '/API/Audit-Logs/', '/api/dataset/info', '/api/map/stream']) {
    check((await call(p)).status === 401, `anonymous GET ${p} is refused`);
  }
  for (const p of ['/api/simulation/start', '/api/train/rl', '/api/mode', '/api/datasets/select', '/api/datasets/upload', '/Api/Predict']) {
    check((await call(p, {})).status === 401, `anonymous POST ${p} is refused`);
  }
  const creds = { username: 'admin', password: 'FirstPass123!' };
  check((await call('/api/auth/setup', creds, { 'X-Forwarded-For': '203.0.113.5' })).status === 403, 'remote first-run setup is refused');
  check((await call('/api/auth/setup', creds, { Origin: 'http://evil.example' })).status === 403, 'cross-origin setup is refused');
  const setup = await call('/api/auth/setup', creds);
  const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  check(setup.ok && /HttpOnly/.test(setup.headers.get('set-cookie') || '') && /SameSite=Strict/.test(setup.headers.get('set-cookie') || ''), 'local setup works with a strict HttpOnly cookie');
  check((await call('/api/audit-logs', undefined, { Cookie: cookie })).ok, 'administrator can read audit logs');
  check((await call('/api/simulation/stop', {}, { Cookie: cookie, Origin: 'http://evil.example' })).status === 403, 'cross-origin mutation with a cookie is refused');
  check((await call('/api/datasets/import-orion-local', { inputDir: '/etc' }, { Cookie: cookie })).status === 403, 'folder import outside ORION_DATASET_DIR is refused');
  check((await call('/api/distributed-rl/benchmark', {}, { Cookie: cookie })).status === 400, 'benchmark refuses untrained models');
  const home = await call('/');
  check(Boolean(home.headers.get('content-security-policy')) && home.headers.get('x-frame-options') === 'DENY', 'security headers are present');
  for (const p of ['/data/admin-auth.json', '/data/ddos_detection.sqlite']) {
    const body = await (await call(p)).text();
    check(!body.includes('passwordHash') && !body.startsWith('SQLite'), `${p} is not downloadable`);
  }
  const changed = await call('/api/auth/change-password', { currentPassword: creds.password, newPassword: 'SecondPass456!' }, { Cookie: cookie });
  check(changed.ok, 'password change succeeds');
  check((await call('/api/audit-logs', undefined, { Cookie: cookie })).status === 401, 'old session is revoked');
  const saved = fs.readFileSync(path.join(dir, 'data', 'admin-auth.json'), 'utf8');
  check(!saved.includes('SecondPass456!'), 'only a password hash is stored');
  server.kill();
  const { AuthService } = await import('../src/backend/authService.ts');
  process.chdir(dir);
  delete process.env.ADMIN_PASSCODE;
  const reloaded = new AuthService();
  check(reloaded.login('admin', 'SecondPass456!').success, 'new password survives a restart');
  check(!reloaded.login('admin', creds.password).success, 'old password no longer works');
} catch (err) {
  failed++;
  console.error(err);
} finally {
  server.kill();
  process.chdir(root);
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
}
console.log(`\nAccess Control Tests Completed: ${passed} passed, ${failed} failed.`);
process.exit(failed ? 1 : 0);
