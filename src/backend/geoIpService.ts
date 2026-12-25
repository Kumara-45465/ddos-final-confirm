import net from 'net';
import { GeoIpLookupResult } from '../ml/types.ts';
import { SQLiteService } from './db.ts';
import { validateGeoIpProviderUrl } from './envConfig.ts';

const GEO_DISCLAIMER =
  'IP geolocation is approximate and does not identify an exact physical attacker location.';

export class GeoIpService {
  private readonly cacheTtlMs = 24 * 3600 * 1000;
  private readonly negativeCacheTtlMs = 60 * 1000;
  private memoryCache = new Map<string, GeoIpLookupResult>();
  private errorCache = new Map<string, GeoIpLookupResult>();

  private cacheHits = 0;
  private liveLookups = 0;
  private errorCount = 0;
  private lastErrorMessage: string | null = null;
  private lastErrorAt: number | null = null;

  constructor(private db: SQLiteService) {}

  /**
   * Checks whether an IPv4 or IPv6 address is private, loopback, link-local, documentation, or reserved.
   * Private/reserved IPs are NEVER assigned public coordinates.
   */
  public isPrivateOrReservedIp(ip: string): boolean {
    const clean = (ip || '').trim().replace(/^::ffff:/, '');
    const version = net.isIP(clean);
    if (version === 0) return true;

    if (version === 4) {
      const parts = clean.split('.').map(Number);
      if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return true;
      const [a, b, c] = parts;
      if (a === 0 || a === 10 || a === 127) return true; // Current network, RFC1918, Loopback
      if (a === 169 && b === 254) return true; // Link-local
      if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
      if (a === 192 && b === 168) return true; // RFC1918
      if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC6598
      if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
      if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
      if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
      if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
      if (a >= 224) return true; // Multicast & Reserved
      return false;
    }

    // IPv6 private/loopback checks
    const lower = clean.toLowerCase();
    if (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fe80:') ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('2001:db8:')
    ) {
      return true;
    }
    return false;
  }

  public getHealthStats() {
    const urlCheck = validateGeoIpProviderUrl(process.env.GEOIP_PROVIDER_URL);
    return {
      providerUrl: urlCheck.resolvedUrl,
      providerValid: urlCheck.valid,
      cacheHits: this.cacheHits,
      liveLookups: this.liveLookups,
      errorCount: this.errorCount,
      lastErrorMessage: this.lastErrorMessage,
      lastErrorAt: this.lastErrorAt,
      memoryCacheSize: this.memoryCache.size,
    };
  }

  public async lookupIp(rawIp: string): Promise<GeoIpLookupResult> {
    const ip = (rawIp || '').trim().replace(/^::ffff:/, '');

    if (!ip || net.isIP(ip) === 0 || this.isPrivateOrReservedIp(ip)) {
      return {
        ip: ip || 'Unavailable',
        eligible: false,
        isPrivateOrReserved: true,
        status: 'PRIVATE_OR_RESERVED',
        country: 'Private / Reserved Network',
        countryCode: 'PRIV',
        city: 'Location unavailable',
        latitude: null,
        longitude: null,
        isp: 'Local / Reserved / Non-routable',
        asn: 'N/A',
        cachedAt: Date.now(),
        disclaimer: GEO_DISCLAIMER,
      };
    }

    const now = Date.now();

    // 1. In-memory positive cache
    const memHit = this.memoryCache.get(ip);
    if (memHit && now - memHit.cachedAt < this.cacheTtlMs) {
      this.cacheHits += 1;
      return { ...memHit, cacheHit: true };
    }

    // 2. SQLite persistent positive cache
    const cached = this.db.getCachedGeo(ip);
    if (cached && now - cached.cachedAt < this.cacheTtlMs && cached.status === 'RESOLVED') {
      this.cacheHits += 1;
      this.setMemoryCache(ip, cached);
      return { ...cached, cacheHit: true };
    }

    // 3. Short negative/backoff cache (60s) to prevent retry storms on transient provider errors
    const errHit = this.errorCache.get(ip);
    if (errHit && now - errHit.cachedAt < this.negativeCacheTtlMs) {
      return { ...errHit, cacheHit: true };
    }

    // 4. Validate GEOIP_PROVIDER_URL cleanly
    const urlCheck = validateGeoIpProviderUrl(process.env.GEOIP_PROVIDER_URL);
    const baseUrl = urlCheck.resolvedUrl;
    const geoToken = process.env.GEOIP_API_TOKEN?.trim();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);

    try {
      const lowerBase = baseUrl.toLowerCase();
      const isIpInfo = lowerBase.includes('ipinfo.io');
      const isIpApiCo = lowerBase.includes('ipapi.co');

      const endpoint = isIpInfo
        ? `${baseUrl}/${encodeURIComponent(ip)}/json`
        : isIpApiCo
          ? `${baseUrl}/${encodeURIComponent(ip)}/json/`
          : `${baseUrl}/${encodeURIComponent(ip)}?fields=status,message,country,countryCode,city,lat,lon,isp,as,query`;

      const headers: Record<string, string> = { Accept: 'application/json' };
      if (geoToken && baseUrl.startsWith('https://')) {
        headers.Authorization = `Bearer ${geoToken}`;
      }

      const resp = await fetch(endpoint, { headers, signal: controller.signal });
      clearTimeout(timer);

      if (!resp.ok) {
        const msg = `GeoIP provider HTTP ${resp.status}`;
        return this.recordUnavailable(ip, baseUrl, msg);
      }

      const data: any = await resp.json();
      if (data?.status === 'fail' || data?.error === true) {
        const msg = String(data?.message || data?.reason || 'Provider rejected lookup');
        return this.recordUnavailable(ip, baseUrl, msg);
      }

      let lat: number | null =
        typeof data?.lat === 'number'
          ? data.lat
          : typeof data?.latitude === 'number'
            ? data.latitude
            : null;
      let lon: number | null =
        typeof data?.lon === 'number'
          ? data.lon
          : typeof data?.longitude === 'number'
            ? data.longitude
            : null;

      if ((lat === null || lon === null) && typeof data?.loc === 'string' && data.loc.includes(',')) {
        const [latStr, lonStr] = data.loc.split(',');
        const parsedLat = Number(latStr);
        const parsedLon = Number(lonStr);
        if (Number.isFinite(parsedLat) && Number.isFinite(parsedLon)) {
          lat = parsedLat;
          lon = parsedLon;
        }
      }

      if (data && lat !== null && lon !== null && Number.isFinite(lat) && Number.isFinite(lon)) {
        const orgText = typeof data.org === 'string' ? data.org : '';
        const asnFromOrg = orgText.startsWith('AS') ? orgText.split(' ')[0] : '';
        const result: GeoIpLookupResult = {
          ip,
          eligible: true,
          isPrivateOrReserved: false,
          status: 'RESOLVED',
          country: data.country_name || data.country || 'Unknown',
          countryCode:
            data.countryCode ||
            data.country_code ||
            (typeof data.country === 'string' && data.country.length === 2 ? data.country : 'UNK'),
          city: data.city || 'Location unavailable',
          latitude: lat,
          longitude: lon,
          isp: data.isp || orgText || 'Unknown ISP',
          asn: data.as || data.asn || asnFromOrg || 'Unknown ASN',
          cachedAt: Date.now(),
          disclaimer: GEO_DISCLAIMER,
          provider: baseUrl,
          cacheHit: false,
        };
        this.liveLookups += 1;
        this.errorCache.delete(ip);
        this.setMemoryCache(ip, result);
        this.db.saveCachedGeo(result);
        return result;
      }

      return this.recordUnavailable(ip, baseUrl, 'GeoIP response missing valid coordinates');
    } catch (err: any) {
      clearTimeout(timer);
      const msg = err?.name === 'AbortError' ? 'GeoIP lookup timed out' : err?.message || 'GeoIP lookup error';
      return this.recordUnavailable(ip, baseUrl, msg);
    }
  }

  private setMemoryCache(ip: string, entry: GeoIpLookupResult): void {
    if (this.memoryCache.size >= 2000) {
      const oldestKey = this.memoryCache.keys().next().value;
      if (oldestKey) this.memoryCache.delete(oldestKey);
    }
    this.memoryCache.set(ip, entry);
  }

  private recordUnavailable(ip: string, providerUrl: string, errorMessage: string): GeoIpLookupResult {
    this.errorCount += 1;
    this.lastErrorMessage = errorMessage;
    this.lastErrorAt = Date.now();
    const res: GeoIpLookupResult = {
      ip,
      eligible: true,
      isPrivateOrReserved: false,
      status: 'UNAVAILABLE',
      country: 'Location unavailable',
      countryCode: 'N/A',
      city: 'Location unavailable',
      latitude: null,
      longitude: null,
      isp: 'Unavailable',
      asn: 'Unavailable',
      cachedAt: Date.now(),
      disclaimer: GEO_DISCLAIMER,
      provider: providerUrl,
      cacheHit: false,
      errorMessage,
    };
    this.errorCache.set(ip, res);
    return res;
  }
}
