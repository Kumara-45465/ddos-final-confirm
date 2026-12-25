import fs from 'fs';
import path from 'path';
import { SQLiteService } from '../src/backend/db.ts';
import { GeoIpService } from '../src/backend/geoIpService.ts';
import { ThreatIntelService } from '../src/backend/threatIntelService.ts';
import { FirewallService } from '../src/backend/firewallService.ts';
import { IpMaskingService } from '../src/backend/ipMaskingService.ts';
import { ThreatAnalysisService } from '../src/backend/threatAnalysisService.ts';
import { getEnvironmentValidationReport, validateGeoIpProviderUrl } from '../src/backend/envConfig.ts';

async function runAdvancedSecurityTests() {
  console.log('--- Starting Prompt 2 Advanced Cybersecurity Module Tests (13 Scenarios) ---');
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

  const testDataDir = path.resolve(`./data_test_adv_${Date.now()}`);
  const db = new SQLiteService(testDataDir);
  await db.initialize();

  // Clear optional keys to test scenario 13 cleanly
  const origAbuseKey = process.env.ABUSEIPDB_API_KEY;
  const origGeoUrl = process.env.GEOIP_PROVIDER_URL;
  delete process.env.ABUSEIPDB_API_KEY;
  delete process.env.GEOIP_PROVIDER_URL;

  const geo = new GeoIpService(db);
  const intel = new ThreatIntelService(db, geo);
  const fw = new FirewallService(db, intel);
  const masking = new IpMaskingService(db);
  const analysis = new ThreatAnalysisService(db, geo, intel);

  try {
    // 1. Malicious IOC IP vs normal benign IP
    const maliciousRep = await intel.checkIpReputation('198.51.100.250');
    const normalRep = await intel.checkIpReputation('8.8.8.8');
    assert(
      maliciousRep.notes.includes('Matched IOC') && maliciousRep.reputationScore >= 60,
      '1a. Identifies known IOC IP (198.51.100.250) with elevated threat reputation score'
    );
    assert(
      !normalRep.notes.includes('Matched IOC') && normalRep.reputationScore < 50 && normalRep.listStatus === 'NONE',
      '1b. Scores normal unflagged public IP (8.8.8.8) below threat threshold'
    );

    // 2. Whitelisted / protected IP guard
    db.setIpListEntry('198.51.100.88', 'WHITELIST', 'Trusted partner monitoring node', 'socadmin');
    assert(intel.isProtectedIp('127.0.0.1') === true, '2a. Protects localhost 127.0.0.1');
    assert(intel.isProtectedIp('198.51.100.88') === true, '2b. Protects explicitly WHITELISTed IP');
    const whiteElig = intel.evaluateAutoBlockEligibility('198.51.100.88', 0.99, ['High traffic']);
    assert(whiteElig.allowed === false, '2c. Auto-block eligibility rejects whitelisted IP');
    let threwProtected = false;
    try {
      fw.validateTargetIpForPrevention('198.51.100.88');
    } catch {
      threwProtected = true;
    }
    assert(threwProtected === true, '2d. FirewallService rejects manual prevention on whitelisted IP');

    // 3. Private / reserved IP exclusion from GeoIP & AbuseIPDB
    const privGeo = await geo.lookupIp('10.24.0.15');
    const privRep = await intel.checkIpReputation('192.168.10.42');
    assert(
      privGeo.status === 'PRIVATE_OR_RESERVED' && privGeo.latitude === null && privGeo.longitude === null,
      '3a. Private/reserved IP excluded from GeoIP with null coordinates'
    );
    assert(
      privRep.geo.isPrivateOrReserved === true && privRep.abuseConfidenceScore === null,
      '3b. Private IP skips external AbuseIPDB reputation lookup'
    );

    // 4. GeoIP URL validation (reject token mistaken for URL) + HTTP/network failure fallback
    const badTokenCheck = validateGeoIpProviderUrl('f9c023a7b8e11223344556677889900aabbccdde');
    assert(
      badTokenCheck.valid === false && badTokenCheck.resolvedUrl === 'http://ip-api.com/json',
      '4a. Rejects API token mistakenly supplied in GEOIP_PROVIDER_URL and falls back safely'
    );
    const validUrlCheck = validateGeoIpProviderUrl('https://ipinfo.io/');
    assert(
      validUrlCheck.valid === true && validUrlCheck.resolvedUrl === 'https://ipinfo.io',
      '4b. Accepts valid HTTPS GeoIP endpoint URL'
    );

    // Simulate GeoIP HTTP 503 failure cleanly using a public IP
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async () => ({ ok: false, status: 503, json: async () => ({}) }) as any);
    const failedGeo = await geo.lookupIp('93.184.216.34');
    globalThis.fetch = realFetch;
    assert(
      failedGeo.status === 'UNAVAILABLE' && failedGeo.latitude === null && failedGeo.longitude === null,
      '4c. GeoIP network/HTTP error returns UNAVAILABLE cleanly with zero fabricated coordinates'
    );

    // 5. Static phishing URL detection (MUST NEVER auto-visit URLs)
    let fetchInvokedForPhishing = false;
    globalThis.fetch = (async () => {
      fetchInvokedForPhishing = true;
      throw new Error('Phishing analyzer must never perform outbound HTTP fetches!');
    }) as any;
    const phishLookalike = analysis.analyzePhishingUrl('http://paypa1-secure-login.xyz/verify-account');
    const phishIp = analysis.analyzePhishingUrl('http://198.51.100.44:8080/signin');
    const phishSafe = analysis.analyzePhishingUrl('https://github.com/openai');
    globalThis.fetch = realFetch;

    assert(fetchInvokedForPhishing === false, '5a. Phishing analyzer NEVER automatically visits or fetches submitted URLs');
    assert(
      phishLookalike.verdict === 'HIGH_RISK_PHISHING' && phishLookalike.riskScore >= 60 && phishLookalike.autoVisited === false,
      '5b. Detects brand lookalike + deceptive phishing keywords'
    );
    assert(phishIp.isIpLiteral === true && phishIp.riskScore >= 40, '5c. Flags raw IP-literal login URL');
    assert(phishSafe.verdict === 'SAFE' && phishSafe.riskScore < 30, '5d. Classifies legitimate domain safely');

    // 6. Port scanning detection (vertical, horizontal, SYN stealth)
    const verticalProbes = [21, 22, 23, 25, 80, 443, 3389, 8080].map((port) => ({
      srcIp: '203.0.113.55',
      dstIp: '10.0.0.10',
      dstPort: port,
      flags: 'SYN',
    }));
    const portEvents = analysis.analyzePortScanBatch(verticalProbes);
    assert(
      portEvents.length === 1 && (portEvents[0].scanType === 'SYN_STEALTH_PROBE' || portEvents[0].scanType === 'VERTICAL_PORT_SCAN'),
      '6a. Detects multi-port SYN stealth / vertical port scan'
    );
    const sweepProbes = ['10.0.0.11', '10.0.0.12', '10.0.0.13', '10.0.0.14'].map((dstIp) => ({
      srcIp: '203.0.113.56',
      dstIp,
      dstPort: 22,
    }));
    const sweepEvents = analysis.analyzePortScanBatch(sweepProbes);
    assert(
      sweepEvents.length === 1 && sweepEvents[0].scanType === 'HORIZONTAL_HOST_SWEEP',
      '6b. Detects horizontal SSH host sweep across multiple destinations'
    );

    // 7. Brute-force detection + cooldown + legitimate user protection
    analysis.recordAuthAttempt({ srcIp: '198.51.100.70', username: 'alice', success: true });
    let legitBypassEvent = null;
    for (let i = 0; i < 6; i++) {
      legitBypassEvent = analysis.recordAuthAttempt({ srcIp: '198.51.100.70', username: 'alice', success: false });
    }
    assert(
      legitBypassEvent !== null && legitBypassEvent.protectedUserBypassed === true && legitBypassEvent.cooldownActive === false,
      '7a. Protects recently verified legitimate user from accidental brute-force IP lockout'
    );

    let attackerBfEvent = null;
    for (let i = 0; i < 6; i++) {
      attackerBfEvent = analysis.recordAuthAttempt({ srcIp: '203.0.113.71', username: `user${i}`, success: false });
    }
    assert(
      attackerBfEvent !== null && attackerBfEvent.patternType === 'CREDENTIAL_STUFFING' && attackerBfEvent.cooldownActive === true,
      '7b. Detects brute-force / credential stuffing and activates cooldown for untrusted IP'
    );

    // 8. Botnet detection (periodic beaconing CV, coordinated swarm, insufficient data)
    const botBeacon = analysis.analyzeBotnetSequence({
      srcIp: '10.0.0.25',
      dstIp: '198.51.100.250',
      dstPort: 4444,
      timestampsSec: [0, 60, 120, 180, 240],
      peerHostsCount: 4,
    });
    assert(
      (botBeacon.patternType === 'COORDINATED_SWARM' || botBeacon.patternType === 'PERIODIC_BEACONING') &&
        botBeacon.jitterCv !== null &&
        botBeacon.jitterCv < 0.05,
      '8a. Detects periodic C2 beaconing and coordinated swarm with jitter CV'
    );
    const botShort = analysis.analyzeBotnetSequence({
      srcIp: '10.0.0.25',
      dstIp: '93.184.216.34',
      dstPort: 443,
      timestampsSec: [0, 60],
    });
    assert(
      botShort.patternType === 'INSUFFICIENT_DATA' && botShort.jitterCv === null,
      '8b. Reports INSUFFICIENT_DATA cleanly when fewer than 4 timestamps exist'
    );

    // 9. IP spoofing detection (confirmed bogon-on-WAN vs suspected TTL vs insufficient packet data)
    const spfConfirmed = analysis.analyzeIpSpoofing({ srcIp: '192.168.1.99', interfaceContext: 'EXTERNAL_WAN' });
    const spfSuspected = analysis.analyzeIpSpoofing({
      srcIp: '93.184.216.34',
      interfaceContext: 'EXTERNAL_WAN',
      packetTtl: 12,
      expectedTtl: 64,
    });
    const spfInsufficient = analysis.analyzeIpSpoofing({ srcIp: '8.8.4.4', interfaceContext: 'UNKNOWN' });
    assert(spfConfirmed.verdict === 'CONFIRMED_SPOOFING', '9a. Confirms spoofing for private IP claimed on EXTERNAL_WAN');
    assert(spfSuspected.verdict === 'SUSPECTED_SPOOFING', '9b. Separates suspected TTL spoofing from confirmed spoofing');
    assert(spfInsufficient.verdict === 'INSUFFICIENT_PACKET_DATA', '9c. Marks missing packet headers as INSUFFICIENT_PACKET_DATA');

    // 10. Malware communication detection (IOC + DGA entropy + explicit endpoint disclaimer)
    const malIoc = await analysis.analyzeMalwareCommunication({
      srcIp: '10.0.0.30',
      destination: 'c2-beacon-test.example.invalid',
      dstPort: 4444,
    });
    const malDga = await analysis.analyzeMalwareCommunication({
      srcIp: '10.0.0.30',
      destination: 'qx7zk9m2v8p4r1w9z.com',
      dstPort: 443,
    });
    assert(
      malIoc.verdict === 'KNOWN_MALICIOUS_C2' && malIoc.scopeDisclaimer.includes('Does NOT scan or clean endpoint'),
      '10a. Detects outbound malicious IOC domain and preserves honest endpoint scope disclaimer'
    );
    assert(
      (malDga.dgaEntropyScore || 0) >= 3.55 && malDga.verdict !== 'CLEAN',
      '10b. Flags high-entropy DGA-like outbound domain'
    );

    // 11. IP masking consistency & audited administrator reveal
    const maskA = masking.generatePseudonym('203.0.113.88');
    const maskB = masking.generatePseudonym('203.0.113.88');
    const pubMask = masking.getPublicMaskedRecord('203.0.113.88') as any;
    assert(maskA.pseudonymousId === maskB.pseudonymousId && maskA.pseudonymousId.startsWith('PSEUDO-'), '11a. Consistent HMAC pseudonymization across calls');
    assert(pubMask.originalIp === undefined, '11b. Public masked record omits original IP address');
    const revealRes = masking.revealOriginalIp({
      pseudonymousId: maskA.pseudonymousId,
      knownIps: ['203.0.113.88'],
      adminUsername: 'socadmin',
      requesterIp: '127.0.0.1',
      reason: 'Unit test audit check',
    });
    assert(
      revealRes.found === true && revealRes.originalIp === '203.0.113.88' && db.getIpMaskAccessLogs(10).length >= 1,
      '11c. Admin reveal recovers original IP and writes SQLite access audit log'
    );

    // 12. Firewall prevention: Dry-Run (SIMULATION), temporary expiry, manual unblock, Emergency Unblock All
    fw.setMode('SIMULATION', true, false);
    const dryRunRes = await fw.applyPreventionAction({
      ip: '198.51.100.201',
      action: 'TEMPORARY_BLOCK',
      durationMinutes: 10,
      reason: 'Port scan dry-run block',
      evidence: ['12 distinct ports probed in 120s'],
      confidence: 0.92,
      isManualAdminRequest: true,
    });
    assert(
      dryRunRes.rule.executionMode === 'SIMULATION' && dryRunRes.rule.verifiedOnOs === false && dryRunRes.rule.status === 'ACTIVE',
      '12a. Dry-run firewall block records ACTIVE SIMULATION rule without altering OS firewall'
    );

    // Test temporary block auto-expiry
    const expiredRuleRes = await fw.applyPreventionAction({
      ip: '198.51.100.202',
      action: 'TEMPORARY_BLOCK',
      durationMinutes: 1,
      reason: 'Short TTL rule',
      confidence: 0.91,
      isManualAdminRequest: true,
    });
    // Backdate expiresAt in DB directly to test expiry sweep deterministically
    db.insertFirewallRule({ ...expiredRuleRes.rule, expiresAt: Date.now() - 5000 });
    const expiredCount = await fw.expireStaleRules();
    const afterExpiry = db.getFirewallRules().find((r) => r.ruleId === expiredRuleRes.rule.ruleId);
    assert(expiredCount >= 1 && afterExpiry?.status === 'EXPIRED', '12b. Temporary block auto-expires when duration elapses');

    // Test emergency unblock all
    const emergRes = await fw.emergencyUnblockAll('socadmin');
    assert(
      emergRes.releasedCount >= 1 && fw.executionMode === 'MONITOR' && db.getBlacklistedIps().length === 0,
      '12c. Emergency Unblock All releases active blocks and resets executionMode to MONITOR'
    );

    // 13. Graceful behavior when API keys are missing
    const envReport = getEnvironmentValidationReport();
    assert(
      envReport.abuseIpDbConfigured === false &&
        envReport.warnings.length > 0 &&
        envReport.capabilities.length >= 6,
      '13. Reports missing API keys gracefully via warnings and capability matrix without throwing'
    );
  } finally {
    if (fw && (fw as any).expiryTimer) clearInterval((fw as any).expiryTimer);
    db.close();
    if (origAbuseKey !== undefined) process.env.ABUSEIPDB_API_KEY = origAbuseKey;
    if (origGeoUrl !== undefined) process.env.GEOIP_PROVIDER_URL = origGeoUrl;
    if (fs.existsSync(testDataDir)) {
      fs.rmSync(testDataDir, { recursive: true, force: true });
    }
  }

  console.log(`--- Advanced Security Tests Finished: ${passed} Passed, ${failed} Failed ---`);
  if (failed > 0) process.exit(1);
}

runAdvancedSecurityTests();
