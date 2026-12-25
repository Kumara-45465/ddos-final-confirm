import fs from 'fs';
import path from 'path';
import { resolveTrustProxySetting } from '../src/backend/envConfig.ts';
import { SQLiteService } from '../src/backend/db.ts';
import { GeoIpService } from '../src/backend/geoIpService.ts';
import { SimulationService } from '../src/backend/simulationService.ts';

async function runGlobalAttackMapTests() {
  console.log('--- Starting Global Attack Intelligence Map Unit & Pipeline Tests ---');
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

  // 1. Trusted proxy resolution checks
  assert(resolveTrustProxySetting(undefined) === 'loopback' || resolveTrustProxySetting(undefined) === 1, 'Default trust proxy is loopback (or 1 on Cloud Run)');
  assert(resolveTrustProxySetting('true') === 1, 'TRUST_PROXY=true safely clamps to 1 trusted proxy hop');
  assert(resolveTrustProxySetting('99') === 5, 'Numeric TRUST_PROXY clamps to max 5 hops');
  assert(resolveTrustProxySetting('bogus-value') === 'loopback', 'Invalid TRUST_PROXY rejects cleanly to loopback');

  const testDir = path.resolve(process.cwd(), `data_test_map_${Date.now()}`);
  fs.mkdirSync(testDir, { recursive: true });
  const originalFetch = globalThis.fetch;

  try {
    const db = new SQLiteService(testDir);
    await db.initialize();

    const sim = new SimulationService(db);

    // 2. Private, loopback, reserved, CGNAT, and TEST-NET filtering
    const privateSamples = [
      '127.0.0.1',
      '10.24.1.9',
      '172.16.45.2',
      '192.168.100.5',
      '100.64.12.1',
      '198.51.100.42',
      '203.0.113.10',
      '::1',
      'fc00::1234',
    ];
    assert(
      privateSamples.every((ip) => sim.geoIpService.isPrivateOrReservedIp(ip)),
      'All private, loopback, CGNAT, and TEST-NET IPv4/IPv6 ranges are strictly excluded'
    );
    assert(
      !sim.geoIpService.isPrivateOrReservedIp('8.8.8.8') && !sim.geoIpService.isPrivateOrReservedIp('1.1.1.1'),
      'Public IPv4 addresses (8.8.8.8, 1.1.1.1) pass public eligibility filter'
    );

    // 3. Accurate GeoIP parsing, caching, and negative error backoff
    const geoSvc = new GeoIpService(db);
    let fetchCalls = 0;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      fetchCalls += 1;
      const url = String(input);
      if (url.includes('8.8.4.4')) {
        return new Response(
          JSON.stringify({
            ip: '8.8.4.4',
            country: 'United States',
            country_name: 'United States',
            country_code: 'US',
            city: 'Mountain View',
            latitude: 37.422,
            longitude: -122.084,
            org: 'AS15169 Google LLC',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('45.33.32.156')) {
        return new Response('Rate limited', { status: 429 });
      }
      return new Response('{}', { status: 404 });
    }) as typeof fetch;

    // Force known provider schema for deterministic mock verification
    (geoSvc as any).providerUrl = 'https://ipapi.co/{ip}/json/';
    (geoSvc as any).providerValid = true;

    const firstLookup = await geoSvc.lookupIp('8.8.4.4');
    assert(firstLookup.status === 'RESOLVED', 'Public IP lookup succeeds with provider response');
    assert(
      firstLookup.country === 'United States' &&
        firstLookup.city === 'Mountain View' &&
        Math.abs((firstLookup.latitude ?? 0) - 37.422) < 0.0001 &&
        Math.abs((firstLookup.longitude ?? 0) + 122.084) < 0.0001,
      'GeoIP coordinates, country, and city match provider payload accurately'
    );
    assert(fetchCalls === 1, 'First lookup hit provider once');

    const secondLookup = await geoSvc.lookupIp('8.8.4.4');
    assert(secondLookup.cacheHit === true && fetchCalls === 1, 'Second lookup uses memory/SQLite cache without extra HTTP call');

    const rateLimitedLookup = await geoSvc.lookupIp('45.33.32.156');
    assert(
      rateLimitedLookup.status === 'UNAVAILABLE' &&
        rateLimitedLookup.latitude === null &&
        rateLimitedLookup.longitude === null,
      'Provider error returns UNAVAILABLE with null coordinates (zero fabrication)'
    );
    const cachedErrorRetry = await geoSvc.lookupIp('45.33.32.156');
    assert(fetchCalls === 2 && cachedErrorRetry.status === 'UNAVAILABLE', 'Negative error backoff prevents immediate retry storm');

    // 4. Origin categorization guarantees (never mislabel simulation or manual probe as live)
    assert(
      sim.classifyOriginCategory({ modelVersion: 'GEOIP-PROBE', datasetSource: 'MANUAL_PROBE', operatingMode: 'MONITOR' }) === 'MANUAL_PROBE',
      'Manual IP probes are tagged MANUAL_PROBE'
    );
    assert(
      sim.classifyOriginCategory({ modelVersion: 'v1.0.0', datasetSource: 'ORION-2026', operatingMode: 'SIMULATION' }) === 'CONTROLLED_SIMULATION',
      'Simulation mode predictions are tagged CONTROLLED_SIMULATION'
    );
    assert(
      sim.classifyOriginCategory({ modelVersion: 'v1.0.0', datasetSource: 'ORION-2026', operatingMode: 'MONITOR' }) === 'DATASET_RECORD',
      'Uploaded dataset flows are tagged DATASET_RECORD'
    );
    assert(
      sim.classifyOriginCategory({ modelVersion: 'v1.0.0', datasetSource: 'LIVE_MONITOR', operatingMode: 'MONITOR' }) === 'LIVE_DETECTION',
      'Live pipeline detections are tagged LIVE_DETECTION'
    );

    // 5. Anti-idle housekeeping telemetry & synthetic cluster broadcast
    sim.observeLiveHttpRequest('127.0.0.1', 'GET', '/api/map/attacks', 0, false);
    assert(
      sim.getLiveTelemetryStatus().isReceivingLiveTelemetry === false,
      'Map polling housekeeping requests never trigger false LIVE status'
    );

    sim.observeLiveHttpRequest('8.8.4.4', 'GET', '/api/health', 256, true);
    assert(
      sim.getLiveTelemetryStatus().isReceivingLiveTelemetry === true && sim.getLiveTelemetryStatus().liveRequests15s >= 1,
      'Real live HTTP traffic immediately activates verified LIVE telemetry status'
    );

    // Insert mixed time-window & origin records to validate map filters and cluster extraction
    const now = Date.now();
    // Swap sim's geoIpService provider URL & cache with deterministic 8.8.4.4 coordinates
    (sim.geoIpService as any).providerUrl = 'https://ipapi.co/{ip}/json/';
    (sim.geoIpService as any).providerValid = true;

    db.insertPrediction({
      trafficId: 'LIVE-ATT-RECENT',
      timestamp: now - 30_000,
      modelType: 'DQN_ADAPTIVE',
      modelVersion: 'v1.0.0',
      prediction: 1,
      actualLabel: 1,
      confidence: 0.96,
      isCorrect: true,
      reward: 1,
      recommendedResponse: 'RATE_LIMIT',
      attackType: 'SYN_FLOOD',
      severityLevel: 'Critical',
      stage: 3,
      datasetSource: 'LIVE_MONITOR',
      operatingMode: 'MONITOR',
      srcIp: '8.8.4.4',
      dstIp: 'Host-Port-3000',
      srcPort: 44444,
      dstPort: 443,
      packetCount: 800,
      byteCount: 64000,
      flowDuration: 1000,
      packetRate: 500,
      protocolName: 'TCP',
      mitigationStatus: 'RATE_LIMITED',
      reasons: ['Live burst'],
    });

    db.insertPrediction({
      trafficId: 'MANUAL-PROBE-OLD',
      timestamp: now - 40 * 60_000, // 40 minutes ago
      modelType: 'DQN_ADAPTIVE',
      modelVersion: 'GEOIP-PROBE',
      prediction: 1,
      actualLabel: 1,
      confidence: 0.92,
      isCorrect: true,
      reward: 0,
      recommendedResponse: 'ALERT',
      attackType: 'HTTP_FLOOD',
      severityLevel: 'High',
      stage: 1,
      datasetSource: 'MANUAL_PROBE',
      operatingMode: 'MONITOR',
      srcIp: '8.8.4.4',
      dstIp: '0.0.0.0',
      srcPort: 0,
      dstPort: 443,
      packetCount: 1,
      byteCount: 64,
      flowDuration: 0,
      packetRate: 1,
      protocolName: 'TCP',
      mitigationStatus: 'MONITORED',
      reasons: ['Manual GeoIP probe'],
    });

    const clusterEvents: any[] = [];
    sim.mapEventBus.on('map:cluster', (ev) => clusterEvents.push(ev));
    await sim.runDistributedScenarioSimulation('SCENARIO_C_IP_ROTATION', 1, false);
    assert(
      clusterEvents.length >= 1 && clusterEvents[0].cluster.originCategory === 'CONTROLLED_SIMULATION',
      'Distributed RL rotation simulation broadcasts cluster telemetry labeled CONTROLLED_SIMULATION'
    );

    const map5m = await sim.getAttackMapData({ minutesBack: 5 });
    const map1h = await sim.getAttackMapData({ minutesBack: 60 });
    const mapLiveOnly = await sim.getAttackMapData({ minutesBack: 60, originCategory: 'LIVE_DETECTION' });

    assert(
      map5m.markers.some((m: any) => m.trafficId === 'LIVE-ATT-RECENT') &&
        !map5m.markers.some((m: any) => m.trafficId === 'MANUAL-PROBE-OLD'),
      '5-minute time filter returns only recent detections and filters out 40-minute-old events'
    );
    assert(
      map1h.markers.some((m: any) => m.trafficId === 'MANUAL-PROBE-OLD' && m.originCategory === 'MANUAL_PROBE'),
      '1-hour time filter includes the manual probe labeled strictly MANUAL_PROBE'
    );
    assert(
      mapLiveOnly.markers.every((m: any) => m.originCategory === 'LIVE_DETECTION') &&
        !mapLiveOnly.markers.some((m: any) => m.trafficId === 'MANUAL-PROBE-OLD'),
      'Origin filter strictly separates LIVE_DETECTION from MANUAL_PROBE and CONTROLLED_SIMULATION'
    );
    assert(
      map1h.distributedClusters.length >= 1 &&
        map1h.uniqueSourceIpsCount >= 1 &&
        map1h.severityCounts.Critical >= 1,
      'Map payload includes distributed RL cluster patterns, unique public source IP count, and severity breakdown'
    );
  } finally {
    globalThis.fetch = originalFetch;
    fs.rmSync(testDir, { recursive: true, force: true });
  }

  console.log(`\nGlobal Attack Map Tests Completed: ${passed} passed, ${failed} failed.`);
  process.exit(failed > 0 ? 1 : 0);
}

runGlobalAttackMapTests().catch((err) => {
  console.error('Global Attack Map test suite crashed:', err);
  process.exit(1);
});
