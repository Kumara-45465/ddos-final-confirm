import type { NetworkFlowRecord } from './types.ts';

/**
 * ORION-2026 and TSD-DDoS rows are time-window / flow aggregates that carry NO IP columns.
 * For the live replay table we attach deterministic, clearly-labelled SIMULATED endpoints so
 * Source IP / Destination IP are visible. Nothing is written back into the dataset: a shallow
 * copy of the record is returned and the original dataset rows stay untouched.
 *
 * Only RFC5737 (documentation) and RFC6598 (CGNAT) ranges are used, so these addresses can never
 * belong to a real host and are never geo-looked-up or sent on a real network.
 */
const ATTACK_PREFIXES = ['203.0.113', '198.51.100', '192.0.2'];
const CLIENT_PREFIX = '100.64';
const VICTIM_IPS = ['192.0.2.10', '192.0.2.11', '192.0.2.80'];

function hash32(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function hasEndpoints(record: NetworkFlowRecord): boolean {
  return Boolean(record.srcIp && record.dstIp);
}

export function withSimulatedEndpoints(record: NetworkFlowRecord): NetworkFlowRecord {
  if (hasEndpoints(record)) return record;

  const seed = hash32(`${record.id}|${record.sourceFile || ''}|${record.timeWindowSerial ?? ''}`);
  const isAttack = record.actualLabel === 1;

  let srcIp = record.srcIp;
  if (!srcIp) {
    if (isAttack) {
      // Many distinct sources per attack window (botnet-like)
      const prefix = ATTACK_PREFIXES[seed % ATTACK_PREFIXES.length];
      srcIp = `${prefix}.${((seed >>> 4) % 253) + 1}`;
    } else {
      srcIp = `${CLIENT_PREFIX}.${(seed >>> 4) % 64}.${((seed >>> 12) % 253) + 1}`;
    }
  }

  const dstPort = record.dstPort ?? (record.protocol === 17 ? 53 : isAttack ? 80 : [80, 443, 443, 8080][seed % 4]);
  const srcPort = record.srcPort ?? 1024 + ((seed >>> 8) % 64000);

  return {
    ...record,
    srcIp,
    dstIp: record.dstIp || VICTIM_IPS[(seed >>> 2) % VICTIM_IPS.length],
    srcPort,
    dstPort,
    endpointsSimulated: true,
  };
}

const SIM_LOCATIONS = [
  { country: 'United States', countryCode: 'US', city: 'Ashburn', lat: 39.0438, lng: -77.4874, isp: 'Simulated ISP US-East', asn: 'AS64500' },
  { country: 'Germany', countryCode: 'DE', city: 'Frankfurt', lat: 50.1109, lng: 8.6821, isp: 'Simulated ISP EU-Central', asn: 'AS64501' },
  { country: 'India', countryCode: 'IN', city: 'Mumbai', lat: 19.076, lng: 72.8777, isp: 'Simulated ISP IN-West', asn: 'AS64502' },
  { country: 'China', countryCode: 'CN', city: 'Beijing', lat: 39.9042, lng: 116.4074, isp: 'Simulated ISP CN-North', asn: 'AS64503' },
  { country: 'Brazil', countryCode: 'BR', city: 'São Paulo', lat: -23.5505, lng: -46.6333, isp: 'Simulated ISP BR-South', asn: 'AS64504' },
  { country: 'Russia', countryCode: 'RU', city: 'Moscow', lat: 55.7558, lng: 37.6173, isp: 'Simulated ISP RU-West', asn: 'AS64505' },
  { country: 'United Kingdom', countryCode: 'GB', city: 'London', lat: 51.5074, lng: -0.1278, isp: 'Simulated ISP UK', asn: 'AS64506' },
  { country: 'Japan', countryCode: 'JP', city: 'Tokyo', lat: 35.6762, lng: 139.6503, isp: 'Simulated ISP JP', asn: 'AS64507' },
  { country: 'Singapore', countryCode: 'SG', city: 'Singapore', lat: 1.3521, lng: 103.8198, isp: 'Simulated ISP SG', asn: 'AS64508' },
  { country: 'Australia', countryCode: 'AU', city: 'Sydney', lat: -33.8688, lng: 151.2093, isp: 'Simulated ISP AU', asn: 'AS64509' },
  { country: 'South Africa', countryCode: 'ZA', city: 'Johannesburg', lat: -26.2041, lng: 28.0473, isp: 'Simulated ISP ZA', asn: 'AS64510' },
  { country: 'Canada', countryCode: 'CA', city: 'Toronto', lat: 43.6532, lng: -79.3832, isp: 'Simulated ISP CA', asn: 'AS64511' },
];

/** Deterministic SIMULATED location for a replayed (non-routable) IP. Never a real geolocation. */
export function simulatedGeoForIp(ip: string) {
  const loc = SIM_LOCATIONS[hash32(ip) % SIM_LOCATIONS.length];
  return {
    ip,
    eligible: true,
    isPrivateOrReserved: true,
    status: 'RESOLVED' as const,
    country: loc.country,
    countryCode: loc.countryCode,
    city: loc.city,
    latitude: loc.lat,
    longitude: loc.lng,
    isp: loc.isp,
    asn: loc.asn,
    cachedAt: Date.now(),
    provider: 'SIMULATED',
    disclaimer: 'SIMULATED location for a replayed dataset row (dataset has no IP data). Not a real geolocation.',
  };
}
