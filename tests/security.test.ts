import os from 'os';
import fsSync from 'fs';
import pathSync from 'path';
import { AuthService } from '../src/backend/authService.ts';
import { AntivirusEngine } from '../src/backend/antivirusEngine.ts';
import { SQLiteService } from '../src/backend/db.ts';
import { GeoIpService } from '../src/backend/geoIpService.ts';
import { ThreatIntelService } from '../src/backend/threatIntelService.ts';
import { FirewallService } from '../src/backend/firewallService.ts';

async function runSecurityTests() {
  console.log('--- Starting Hardened Security, Auth, GeoIP & Firewall Unit Tests ---');
  let passed = 0;
  let failed = 0;

  function assert(cond: boolean, msg: string) {
    if (cond) {
      console.log(`  [PASS] ${msg}`);
      passed++;
    } else {
      console.error(`  [FAIL] ${msg}`);
      failed++;
    }
  }

  // 1. AuthService First-Run Setup & Per-User Scrypt Salting
  delete process.env.ADMIN_PASSCODE;
  const auth = new AuthService(
    // temporary store: tests must never create or read the real administrator account
    pathSync.join(fsSync.mkdtempSync(pathSync.join(os.tmpdir(), 'auth-test-')), 'admin-auth.json')
  );
  assert(auth.isSetupRequired() === true, 'No hardcoded fallback password when ADMIN_PASSCODE env var is unset');

  const setupRes = auth.setupInitialAdmin('socadmin', 'StrongAdmin#2026', '127.0.0.1');
  assert(setupRes.success && Boolean(setupRes.session), 'First-run inline admin setup initializes account securely');
  assert(auth.isSetupRequired() === false, 'setupRequired becomes false after initial admin setup');

  const failRes = auth.login('socadmin', 'WrongPass!', '192.168.1.50');
  assert(!failRes.success, 'Rejects invalid password');

  const loginRes = auth.login('socadmin', 'StrongAdmin#2026', '192.168.1.50');
  assert(loginRes.success && Boolean(loginRes.session?.token), 'Authenticates valid scrypt password');

  const tok = loginRes.session!.token;
  assert(auth.getSession(tok)?.user.username === 'socadmin', 'Session lookup verifies active token');
  assert(auth.logout(tok, '192.168.1.50') === true, 'Logout revokes session');
  assert(auth.getSession(tok) === null, 'Revoked session token cannot be reused');

  // 2. GeoIP Private / Reserved IP Guard (Zero Fake Coordinates)
  const db = new SQLiteService('./data');
  await db.initialize();
  const geo = new GeoIpService(db);

  assert(geo.isPrivateOrReservedIp('127.0.0.1') === true, 'Identifies loopback 127.0.0.1 as private/reserved');
  assert(geo.isPrivateOrReservedIp('192.168.1.10') === true, 'Identifies RFC1918 192.168.x.x as private/reserved');
  assert(geo.isPrivateOrReservedIp('10.0.0.5') === true, 'Identifies RFC1918 10.x.x.x as private/reserved');
  assert(geo.isPrivateOrReservedIp('8.8.8.8') === false, 'Identifies 8.8.8.8 as public IP');

  const privGeo = await geo.lookupIp('192.168.1.10');
  assert(privGeo.latitude === null && privGeo.longitude === null && privGeo.status === 'PRIVATE_OR_RESERVED', 'Never fabricates lat/lng for private/reserved IPs');

  // 3. FirewallService MONITOR Default & Protected IP Guard
  const intel = new ThreatIntelService(db, geo);
  const fw = new FirewallService(db, intel);

  assert(fw.executionMode === 'MONITOR', 'Firewall defaults safely to MONITOR mode on boot');

  let blockedLocalhost = false;
  try {
    await fw.applyPreventionAction({
      ip: '127.0.0.1',
      action: 'DROP',
      reason: 'Test block localhost',
      confidence: 0.99,
    });
  } catch {
    blockedLocalhost = true;
  }
  assert(blockedLocalhost === true, 'Protected IP guard prevents blocking localhost 127.0.0.1');

  let blockedCidr = false;
  try {
    fw.validateTargetIpForPrevention('198.51.100.0/24');
  } catch {
    blockedCidr = true;
  }
  assert(blockedCidr === true, 'Rejects broad CIDR range blocking automatically');

  let rejectedOsWithoutAdmin = false;
  try {
    fw.setMode('OS_ENFORCED', false, true);
  } catch {
    rejectedOsWithoutAdmin = true;
  }
  assert(rejectedOsWithoutAdmin === true, 'Blocks OS_ENFORCED mode when administrator is not authenticated');

  // 4. Antivirus & WAF Shield (Preserved)
  const av = new AntivirusEngine();
  const eicarString = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  const eicarThreat = av.scanBuffer(Buffer.from(eicarString), 'eicar.com', 'application/x-executable');
  assert(eicarThreat?.threatCategory === 'EICAR_TEST', 'Antivirus detects EICAR standard test signature');

  const sqliEvent = av.inspectHttpRequest('/api/users?id=1%20UNION%20SELECT%20null,password_hash', 'GET', {}, {}, '198.51.100.44');
  assert(sqliEvent?.attackType === 'SQL_INJECTION', 'WAF intercepts SQL Injection payload');

  console.log(`--- Security Unit Tests Finished: ${passed} Passed, ${failed} Failed ---`);
  if (failed > 0) process.exit(1);
}

runSecurityTests();
