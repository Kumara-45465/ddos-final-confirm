import os from 'os';
import net from 'net';
import { IpReputationRecord } from '../ml/types.ts';
import { SQLiteService } from './db.ts';
import { GeoIpService } from './geoIpService.ts';

export class ThreatIntelService {
  private protectedSystemIps: Set<string> = new Set(['127.0.0.1', '::1', '0.0.0.0', 'localhost']);

  constructor(
    private db: SQLiteService,
    private geoService: GeoIpService
  ) {
    this.discoverHostIps();
  }

  private discoverHostIps(): void {
    try {
      const ifaces = os.networkInterfaces();
      for (const entries of Object.values(ifaces)) {
        if (!entries) continue;
        for (const entry of entries) {
          if (entry.address) {
            this.protectedSystemIps.add(entry.address);
          }
          // Protect common x.x.x.1 gateway address in detected private subnets
          if (entry.family === 'IPv4' && !entry.internal) {
            const parts = entry.address.split('.');
            if (parts.length === 4) {
              this.protectedSystemIps.add(`${parts[0]}.${parts[1]}.${parts[2]}.1`);
            }
          }
        }
      }
    } catch {
      // Non-fatal
    }
  }

  public isProtectedIp(ip: string): boolean {
    const clean = (ip || '').trim().replace(/^::ffff:/, '');
    if (this.protectedSystemIps.has(clean)) return true;
    const lists = this.db.getIpLists();
    const match = lists.find((l) => l.ip === clean);
    return Boolean(match && (match.listType === 'WHITELIST' || match.listType === 'TRUSTED'));
  }

  public getProtectedIps(): string[] {
    const dynamicTrusted = this.db
      .getIpLists()
      .filter((l) => l.listType === 'WHITELIST' || l.listType === 'TRUSTED')
      .map((l) => l.ip);
    return Array.from(new Set([...this.protectedSystemIps, ...dynamicTrusted]));
  }

  public isAbuseIpDbConfigured(): boolean {
    return Boolean(process.env.ABUSEIPDB_API_KEY && process.env.ABUSEIPDB_API_KEY.trim().length > 10);
  }

  public async checkIpReputation(rawIp: string): Promise<IpReputationRecord> {
    const ip = (rawIp || '').trim().replace(/^::ffff:/, '');
    if (!net.isIP(ip)) {
      throw new Error(`Invalid IPv4/IPv6 address: ${rawIp}`);
    }

    const geo = await this.geoService.lookupIp(ip);
    const lists = this.db.getIpLists();
    const listEntry = lists.find((l) => l.ip === ip);
    const listStatus: IpReputationRecord['listStatus'] = listEntry ? listEntry.listType : 'NONE';
    const protectedSystemIp = this.protectedSystemIps.has(ip);

    // Count historical detections from SQLite (DDoS predictions + IDS events + local IOCs)
    const recents = this.db.getRecentPredictions(500);
    const hits = recents.filter((p) => p.srcIp === ip && p.prediction === 1);
    const idsHits = this.db.getIdsEvents(200).filter((e) => e.srcIp === ip);
    const iocMatch = this.db.getIocRecords().find((ioc) => ioc.active && ioc.indicator === ip.toLowerCase());
    const historicalAttackCount = hits.length + idsHits.length;
    const lastSeenAt = hits[0]?.timestamp || idsHits[0]?.timestamp || null;
    const lastAttackType = hits[0]?.attackType || idsHits[0]?.category || (iocMatch ? iocMatch.category : null);

    let abuseConfidenceScore: number | null = null;
    let abuseTotalReports: number | null = null;
    let notes = 'Assessed using local threat telemetry & behavioral history.';

    const apiKey = process.env.ABUSEIPDB_API_KEY?.trim();
    if (apiKey && apiKey.length >= 16 && !geo.isPrivateOrReserved) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      try {
        const resp = await fetch(
          `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
          {
            headers: {
              Key: apiKey,
              Accept: 'application/json',
            },
            signal: controller.signal,
          }
        );
        clearTimeout(timer);
        if (resp.ok) {
          const json: any = await resp.json();
          if (json?.data) {
            abuseConfidenceScore = Number(json.data.abuseConfidenceScore ?? 0);
            abuseTotalReports = Number(json.data.totalReports ?? 0);
            notes = `AbuseIPDB verified (${abuseTotalReports} reports in last 90d).`;
          }
        } else {
          notes = `AbuseIPDB returned HTTP ${resp.status}; fell back to local intelligence.`;
        }
      } catch {
        clearTimeout(timer);
        notes = 'AbuseIPDB unreachable; continuing cleanly with local behavioral intelligence.';
      }
    } else if (!apiKey || apiKey.length < 16) {
      notes = 'AbuseIPDB API key not configured (optional). Operating with local threat scoring.';
    } else {
      notes = 'Private/reserved IP excluded from external threat intelligence queries.';
    }

    let reputationScore = 10;
    if (listStatus === 'WHITELIST' || listStatus === 'TRUSTED' || protectedSystemIp) {
      reputationScore = 0;
    } else if (listStatus === 'BLACKLIST') {
      reputationScore = 95;
    } else {
      const localBoost = Math.min(60, historicalAttackCount * 15);
      const iocBoost = iocMatch ? 55 : 0;
      const abuseBoost = abuseConfidenceScore !== null ? Math.round(abuseConfidenceScore * 0.7) : 0;
      reputationScore = Math.min(100, Math.max(5, 10 + localBoost + iocBoost + abuseBoost));
    }

    if (iocMatch) {
      notes = `Matched IOC (${iocMatch.category} from ${iocMatch.source}). ${notes}`;
    }

    return {
      ip,
      listStatus,
      protectedSystemIp,
      reputationScore,
      abuseIpDbConfigured: Boolean(apiKey && apiKey.length >= 16),
      abuseConfidenceScore,
      abuseTotalReports,
      geo,
      historicalAttackCount,
      lastSeenAt,
      lastAttackType,
      notes,
    };
  }

  /**
   * Safety & evidence gate required before any automatic IP block is permitted.
   */
  public evaluateAutoBlockEligibility(ip: string, confidence: number, evidence: string[]): {
    allowed: boolean;
    reason: string;
  } {
    const clean = (ip || '').trim().replace(/^::ffff:/, '');
    if (!clean || net.isIP(clean) === 0) {
      return { allowed: false, reason: 'Invalid IP address format.' };
    }
    if (this.isProtectedIp(clean)) {
      return { allowed: false, reason: `Protected IP (${clean}) is immune to automatic blocking.` };
    }
    if (confidence < 0.85) {
      return { allowed: false, reason: `Confidence ${(confidence * 100).toFixed(0)}% is below 85% auto-block threshold.` };
    }
    if (!evidence || evidence.length === 0) {
      return { allowed: false, reason: 'Supporting behavioral or reputation evidence is required prior to auto-block.' };
    }
    return { allowed: true, reason: 'Evidence and safety thresholds satisfied.' };
  }
}
