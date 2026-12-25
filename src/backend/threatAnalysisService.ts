import crypto from 'crypto';
import net from 'net';
import { SQLiteService } from './db.ts';
import { GeoIpService } from './geoIpService.ts';
import { ThreatIntelService } from './threatIntelService.ts';
import {
  BotnetAnalysisResult,
  BruteForceConfig,
  BruteForceEvent,
  IdsCategory,
  IdsEvent,
  InvestigationRecord,
  IocRecord,
  MalwareCommAnalysisResult,
  PhishingAnalysisRecord,
  PortScanEvent,
  SpoofingAnalysisResult,
  SystemAlert,
} from '../ml/types.ts';

const PROTECTED_BRANDS = [
  'google',
  'microsoft',
  'paypal',
  'apple',
  'amazon',
  'github',
  'cloudflare',
  'binance',
  'coinbase',
  'chase',
  'bankofamerica',
  'netflix',
  'office365',
  'outlook',
  'linkedin',
  'dropbox',
  'facebook',
  'instagram',
];

const HIGH_RISK_TLDS = new Set([
  'zip',
  'mov',
  'top',
  'xyz',
  'gq',
  'tk',
  'ml',
  'cf',
  'ga',
  'work',
  'click',
  'link',
  'support',
  'rest',
]);

const SUSPICIOUS_URL_TOKENS = [
  'login',
  'signin',
  'verify',
  'secure',
  'account',
  'update',
  'password',
  'wallet',
  'oauth',
  'mfa',
  'billing',
  'suspend',
  'confirm',
  'unlock',
];

const C2_PORTS = new Set([4444, 5555, 6667, 6697, 1337, 9001, 31337, 8444]);

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function shannonEntropy(input: string): number {
  if (!input) return 0;
  const counts: Record<string, number> = {};
  for (const ch of input) counts[ch] = (counts[ch] || 0) + 1;
  let entropy = 0;
  for (const c of Object.values(counts)) {
    const p = c / input.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export class ThreatAnalysisService {
  // Sliding windows for behavioral modules
  private portProbes: Map<string, { ts: number; dstIp: string; dstPort: number; flags?: string }[]> = new Map();
  private authWindow: Map<string, { ts: number; username: string; success: boolean }[]> = new Map();
  private activeCooldowns: Map<string, { srcIp: string; targetUsername: string; expiresAt: number; reason: string }> =
    new Map();
  private recentLegitUsers: Set<string> = new Set();

  public bruteForceConfig: BruteForceConfig = {
    maxFailedAttempts: 5,
    windowSeconds: 300,
    cooldownMinutes: 15,
    protectLegitimateUsers: true,
  };

  private portScanEvents: PortScanEvent[] = [];
  private bruteForceEvents: BruteForceEvent[] = [];
  private botnetEvents: BotnetAnalysisResult[] = [];
  private malwareCommEvents: MalwareCommAnalysisResult[] = [];
  private spoofingEvents: SpoofingAnalysisResult[] = [];

  constructor(
    private db: SQLiteService,
    private geoService: GeoIpService,
    private threatIntel: ThreatIntelService
  ) {
    this.seedBaselineIocsIfEmpty();
  }

  private seedBaselineIocsIfEmpty(): void {
    const existing = this.db.getIocRecords();
    if (existing.length > 0) return;
    const baseline: IocRecord[] = [
      {
        id: 'IOC-REF-001',
        indicator: '198.51.100.250',
        indicatorType: 'IP',
        category: 'C2_SERVER',
        severity: 'HIGH',
        confidence: 0.92,
        source: 'Local Reference Feed (RFC5737 Test-Net)',
        description: 'Reserved documentation test indicator representing a malicious C2 endpoint for safe offline testing.',
        active: true,
        createdAt: Date.now(),
      },
      {
        id: 'IOC-REF-002',
        indicator: '203.0.113.99',
        indicatorType: 'IP',
        category: 'BOTNET_RELAY',
        severity: 'CRITICAL',
        confidence: 0.95,
        source: 'Local Reference Feed (RFC5737 Test-Net)',
        description: 'Reserved documentation test indicator representing a botnet command relay.',
        active: true,
        createdAt: Date.now(),
      },
      {
        id: 'IOC-REF-003',
        indicator: 'c2-beacon-test.example.invalid',
        indicatorType: 'DOMAIN',
        category: 'MALWARE_HOST',
        severity: 'CRITICAL',
        confidence: 0.97,
        source: 'Local Reference Feed (.invalid RFC2606)',
        description: 'Safe non-routable test domain for validating malware C2 communication detection.',
        active: true,
        createdAt: Date.now(),
      },
      {
        id: 'IOC-REF-004',
        indicator: 'login-secure-verify.example.invalid',
        indicatorType: 'DOMAIN',
        category: 'PHISHING_DOMAIN',
        severity: 'HIGH',
        confidence: 0.91,
        source: 'Local Reference Feed (.invalid RFC2606)',
        description: 'Safe non-routable test domain for phishing link verification.',
        active: true,
        createdAt: Date.now(),
      },
    ];
    for (const item of baseline) {
      this.db.upsertIocRecord(item);
    }
  }

  private emitIdsAndAlert(params: {
    category: IdsCategory;
    srcIp: string;
    dstIp?: string;
    severity: IdsEvent['severity'];
    confidence: number;
    title: string;
    evidence: string[];
    recommendedAction: IdsEvent['recommendedAction'];
  }): IdsEvent {
    const id = `IDS-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
    const ev: IdsEvent = {
      id,
      timestamp: Date.now(),
      category: params.category,
      srcIp: params.srcIp,
      dstIp: params.dstIp,
      severity: params.severity,
      confidence: params.confidence,
      title: params.title,
      evidence: params.evidence,
      recommendedAction: params.recommendedAction,
      preventionApplied: false, // IDS detects ONLY; FirewallService handles prevention separately
      investigationStatus: 'OPEN',
    };
    this.db.insertIdsEvent(ev);

    const alert: SystemAlert = {
      id: `ALT-${id}`,
      timestamp: ev.timestamp,
      severity: ev.severity,
      title: `[IDS · ${ev.category}] ${ev.title}`,
      message: ev.evidence.slice(0, 2).join(' · '),
      srcIp: ev.srcIp,
      attackType: ev.category,
      recommendedAction: ev.recommendedAction,
      acknowledged: false,
    };
    this.db.insertAlert(alert);
    return ev;
  }

  // -------------------------------------------------------------
  // 1. IP Spoofing Detection
  // -------------------------------------------------------------
  public analyzeIpSpoofing(input: {
    srcIp: string;
    packetTtl?: number;
    expectedTtl?: number;
    interfaceContext?: 'EXTERNAL_WAN' | 'INTERNAL_LAN' | 'UNKNOWN';
    forwardedChain?: string[];
    tcpSynCount?: number;
    tcpAckCount?: number;
  }): SpoofingAnalysisResult {
    const ip = (input.srcIp || '').trim().replace(/^::ffff:/, '');
    const reasons: string[] = [];
    const isBogon = !ip || net.isIP(ip) === 0 || this.geoService.isPrivateOrReservedIp(ip);
    const ctx = input.interfaceContext || 'UNKNOWN';
    let verdict: SpoofingAnalysisResult['verdict'] = 'CLEAN';
    let confidence = 0.25;

    if (!ip || net.isIP(ip) === 0) {
      verdict = 'CONFIRMED_SPOOFING';
      confidence = 0.98;
      reasons.push(`Invalid or malformed IP source syntax (${input.srcIp || 'empty'}).`);
    } else {
      // Check reserved/martian ranges on WAN interface
      const parts = net.isIPv4(ip) ? ip.split('.').map(Number) : [];
      const isSpecialInvalid =
        parts.length === 4 && (parts[0] === 0 || parts[0] >= 224 || (parts[0] === 169 && parts[1] === 254));

      if (isSpecialInvalid) {
        verdict = 'CONFIRMED_SPOOFING';
        confidence = 0.97;
        reasons.push(`Source IP ${ip} belongs to non-sourceable martian/multicast/link-local range.`);
      } else if (ctx === 'EXTERNAL_WAN' && isBogon) {
        verdict = 'CONFIRMED_SPOOFING';
        confidence = 0.95;
        reasons.push(`Private/loopback address (${ip}) claimed on external WAN boundary — anti-spoofing uRPF failure.`);
      }

      if (typeof input.packetTtl === 'number' && typeof input.expectedTtl === 'number') {
        const delta = Math.abs(input.expectedTtl - input.packetTtl);
        if (delta > 35 || input.packetTtl < 10) {
          if (verdict !== 'CONFIRMED_SPOOFING') {
            verdict = 'SUSPECTED_SPOOFING';
            confidence = Math.max(confidence, 0.78);
          }
          reasons.push(`Packet TTL anomaly: observed TTL=${input.packetTtl} vs expected baseline TTL=${input.expectedTtl} (delta=${delta}).`);
        }
      } else if (verdict === 'CLEAN') {
        reasons.push('Packet TTL / hop-count header absent: unable to perform TTL spoofing validation without raw packet capture.');
      }

      if (input.forwardedChain && input.forwardedChain.length > 1) {
        const hasMismatch = input.forwardedChain.some((hop) => hop.trim() !== ip);
        if (hasMismatch) {
          if (verdict === 'CLEAN') {
            verdict = 'SUSPECTED_SPOOFING';
            confidence = Math.max(confidence, 0.72);
          }
          reasons.push(`Proxy / X-Forwarded-For chain (${input.forwardedChain.join(' -> ')}) conflicts with socket IP ${ip}.`);
        }
      }

      if ((input.tcpSynCount || 0) > 100 && (input.tcpAckCount || 0) === 0 && verdict === 'CLEAN') {
        verdict = 'SUSPECTED_SPOOFING';
        confidence = Math.max(confidence, 0.74);
        reasons.push('Asymmetric SYN-without-ACK burst consistent with randomized source IP flooding.');
      }

      if (verdict === 'CLEAN' && input.packetTtl === undefined && ctx === 'UNKNOWN') {
        verdict = 'INSUFFICIENT_PACKET_DATA';
        confidence = 0.3;
      }
    }

    const recommendedAction: SpoofingAnalysisResult['recommendedAction'] =
      verdict === 'CONFIRMED_SPOOFING'
        ? 'TEMPORARY_BLOCK'
        : verdict === 'SUSPECTED_SPOOFING'
          ? 'ALERT'
          : 'MONITOR';

    const result: SpoofingAnalysisResult = {
      id: `SPF-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      timestamp: Date.now(),
      srcIp: ip || input.srcIp,
      verdict,
      confidence,
      isBogonOrReserved: isBogon,
      packetTtl: input.packetTtl,
      expectedTtl: input.expectedTtl,
      interfaceContext: ctx,
      reasons,
      recommendedAction,
    };

    this.spoofingEvents.unshift(result);
    if (this.spoofingEvents.length > 150) this.spoofingEvents.pop();

    if (verdict === 'CONFIRMED_SPOOFING' || verdict === 'SUSPECTED_SPOOFING') {
      this.emitIdsAndAlert({
        category: 'IP_SPOOFING',
        srcIp: result.srcIp,
        severity: verdict === 'CONFIRMED_SPOOFING' ? 'CRITICAL' : 'MEDIUM',
        confidence,
        title: `${verdict}: ${result.srcIp}`,
        evidence: reasons,
        recommendedAction,
      });
    }

    return result;
  }

  // -------------------------------------------------------------
  // 2. Phishing URL & Domain Detection (Static — NEVER auto-visits URLs)
  // -------------------------------------------------------------
  public analyzePhishingUrl(rawInput: string): PhishingAnalysisRecord {
    const trimmed = (rawInput || '').trim();
    if (!trimmed) {
      throw new Error('A URL or domain name is required for phishing analysis.');
    }

    // Parse lexically without making ANY outbound HTTP connection
    let normalizedUrlStr = trimmed;
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(normalizedUrlStr)) {
      normalizedUrlStr = `https://${normalizedUrlStr}`;
    }

    let hostname = '';
    let pathAndQuery = '';
    let port = '';
    let hasAtSymbol = trimmed.includes('@');

    try {
      const parsed = new URL(normalizedUrlStr);
      hostname = parsed.hostname.toLowerCase();
      pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
      port = parsed.port;
    } catch {
      hostname = trimmed.split('/')[0].toLowerCase();
      pathAndQuery = trimmed.toLowerCase();
    }

    const evidence: string[] = [];
    let riskScore = 0;

    // 1. Check local IOC feed
    const iocMatch = this.db
      .getIocRecords()
      .find((i) => i.active && (i.indicator === hostname || trimmed.toLowerCase().includes(i.indicator)));
    if (iocMatch) {
      riskScore += 55;
      evidence.push(`Matches local IOC feed (${iocMatch.category}: ${iocMatch.source}).`);
    }

    // 2. IP-literal URL check
    const isIpLiteral = net.isIP(hostname.replace(/^\[|\]$/g, '')) !== 0;
    if (isIpLiteral) {
      riskScore += 30;
      evidence.push(`Hostname is a raw IP literal (${hostname}) instead of a registered domain.`);
    }

    // 3. Punycode / Homoglyph check
    const hasNonAscii = /[^\x00-\x7F]/.test(trimmed);
    const hasPunycode = hostname.includes('xn--');
    const hasPunycodeOrHomoglyph = hasNonAscii || hasPunycode;
    if (hasPunycodeOrHomoglyph) {
      riskScore += 35;
      evidence.push('Contains IDN Punycode (xn--) or non-ASCII homoglyph characters susceptible to lookalike spoofing.');
    }

    // 4. Credential '@' masking check
    if (hasAtSymbol) {
      riskScore += 30;
      evidence.push('URL contains "@" credential delimiter used to mask the actual destination host.');
    }

    // 5. Subdomain depth & hyphen clutter
    const labels = hostname.split('.').filter(Boolean);
    if (labels.length >= 4) {
      riskScore += 15;
      evidence.push(`Excessive subdomain nesting (${labels.length} domain labels).`);
    }
    const hyphenCount = (hostname.match(/-/g) || []).length;
    if (hyphenCount >= 3) {
      riskScore += 15;
      evidence.push(`Multiple hyphens in hostname (${hyphenCount}), typical of deceptive lookalike domains.`);
    }

    // 6. High-risk TLD
    const tld = labels[labels.length - 1] || '';
    if (HIGH_RISK_TLDS.has(tld)) {
      riskScore += 18;
      evidence.push(`Uses high-abuse TLD (.${tld}).`);
    }

    // 7. Brand impersonation / typosquatting check
    let matchedBrand: string | null = null;
    const sld = labels.length >= 2 ? labels[labels.length - 2] : hostname;
    const sldCandidates = Array.from(
      new Set([sld.replace(/[^a-z0-9]/g, ''), ...sld.split('-').map((p) => p.replace(/[^a-z0-9]/g, ''))])
    ).filter((p) => p.length >= 4);
    for (const brand of PROTECTED_BRANDS) {
      if (hostname.includes(brand) && !hostname.endsWith(`${brand}.com`) && !hostname.endsWith(`${brand}.org`)) {
        matchedBrand = brand;
        riskScore += 32;
        evidence.push(`Contains protected brand keyword "${brand}" outside official domain suffix.`);
        break;
      }
      const closeSegment = sldCandidates.find((seg) => {
        const dist = levenshtein(seg, brand);
        return dist > 0 && dist <= 2 && Math.abs(seg.length - brand.length) <= 2;
      });
      if (closeSegment) {
        matchedBrand = brand;
        const dist = levenshtein(closeSegment, brand);
        riskScore += 34;
        evidence.push(`Typosquatting lookalike detected: "${closeSegment}" is edit distance ${dist} from "${brand}".`);
        break;
      }
    }

    // 8. Suspicious credential/lure keywords
    const foundTokens = SUSPICIOUS_URL_TOKENS.filter((tok) => hostname.includes(tok) || pathAndQuery.includes(tok));
    if (foundTokens.length > 0) {
      riskScore += Math.min(25, foundTokens.length * 10);
      evidence.push(`Deceptive credential/lure keywords present: ${foundTokens.join(', ')}.`);
    }

    if (port && port !== '80' && port !== '443') {
      riskScore += 12;
      evidence.push(`Non-standard web port specified (:${port}).`);
    }

    if (/http:\/\//i.test(trimmed) && foundTokens.length > 0) {
      riskScore += 12;
      evidence.push('Unencrypted HTTP scheme combined with authentication keywords.');
    }

    riskScore = Math.min(100, Math.max(0, riskScore));
    if (evidence.length === 0) {
      evidence.push('No deceptive lexical patterns, brand lookalikes, or local IOC matches found.');
    }

    const verdict: PhishingAnalysisRecord['verdict'] =
      riskScore >= 60 ? 'HIGH_RISK_PHISHING' : riskScore >= 30 ? 'SUSPICIOUS' : 'SAFE';

    const record: PhishingAnalysisRecord = {
      id: `PHISH-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      timestamp: Date.now(),
      submittedInput: trimmed,
      normalizedDomain: hostname,
      riskScore,
      verdict,
      evidence,
      matchedBrand,
      hasPunycodeOrHomoglyph,
      isIpLiteral,
      externalIntelNotes:
        'Analyzed strictly via static lexical inspection and local IOCs. Remote URL was NEVER visited or fetched.',
      autoVisited: false,
    };

    this.db.insertPhishingAnalysis(record);

    if (verdict !== 'SAFE') {
      this.emitIdsAndAlert({
        category: 'PHISHING_URL',
        srcIp: hostname,
        severity: verdict === 'HIGH_RISK_PHISHING' ? 'HIGH' : 'MEDIUM',
        confidence: riskScore / 100,
        title: `Phishing Check (${verdict}): ${hostname}`,
        evidence,
        recommendedAction: verdict === 'HIGH_RISK_PHISHING' ? 'ALERT' : 'MONITOR',
      });
    }

    return record;
  }

  // -------------------------------------------------------------
  // 3. Port Scanning Detection
  // -------------------------------------------------------------
  public analyzePortScanBatch(
    connections: { srcIp: string; dstIp: string; dstPort: number; timestamp?: number; flags?: string }[]
  ): PortScanEvent[] {
    const now = Date.now();
    const detected: PortScanEvent[] = [];

    for (const c of connections) {
      const src = (c.srcIp || '').trim();
      if (!src || net.isIP(src) === 0) continue;
      const list = this.portProbes.get(src) || [];
      list.push({ ts: c.timestamp || now, dstIp: c.dstIp || 'Host', dstPort: Number(c.dstPort || 0), flags: c.flags });
      // Retain 120s sliding window
      const trimmed = list.filter((p) => (c.timestamp || now) - p.ts <= 120_000);
      this.portProbes.set(src, trimmed);
    }

    const evaluatedIps = new Set(connections.map((c) => (c.srcIp || '').trim()));
    for (const srcIp of evaluatedIps) {
      const probes = this.portProbes.get(srcIp) || [];
      const distinctPorts = Array.from(new Set(probes.map((p) => p.dstPort).filter((p) => p > 0)));
      const distinctHosts = Array.from(new Set(probes.map((p) => p.dstIp)));
      const synProbes = probes.filter((p) => (p.flags || '').toUpperCase() === 'SYN').length;

      let scanType: PortScanEvent['scanType'] | null = null;
      if (distinctHosts.length >= 4 && distinctPorts.length <= 3) {
        scanType = 'HORIZONTAL_HOST_SWEEP';
      } else if (distinctPorts.length >= 6) {
        scanType = synProbes >= distinctPorts.length * 0.7 ? 'SYN_STEALTH_PROBE' : 'VERTICAL_PORT_SCAN';
      }

      if (scanType) {
        const severity: PortScanEvent['severity'] =
          distinctPorts.length >= 15 || distinctHosts.length >= 10
            ? 'CRITICAL'
            : distinctPorts.length >= 8
              ? 'HIGH'
              : 'MEDIUM';
        const recommendedAction: PortScanEvent['recommendedAction'] =
          severity === 'CRITICAL' ? 'TEMPORARY_BLOCK' : 'RATE_LIMIT';
        const evidence = `Observed ${probes.length} connection probes across ${distinctPorts.length} port(s) and ${distinctHosts.length} destination host(s) within 120s window.`;

        const ev: PortScanEvent = {
          id: `PSCAN-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
          timestamp: Date.now(),
          srcIp,
          scanType,
          distinctPortsCount: distinctPorts.length,
          distinctHostsCount: distinctHosts.length,
          samplePorts: distinctPorts.slice(0, 12),
          severity,
          recommendedAction,
          evidence,
        };
        detected.push(ev);
        this.portScanEvents.unshift(ev);
        if (this.portScanEvents.length > 150) this.portScanEvents.pop();

        this.emitIdsAndAlert({
          category: 'PORT_SCAN',
          srcIp,
          dstIp: distinctHosts[0],
          severity,
          confidence: Math.min(0.98, 0.7 + distinctPorts.length * 0.02),
          title: `${scanType} from ${srcIp}`,
          evidence: [evidence, `Sample ports: ${distinctPorts.slice(0, 8).join(', ')}`],
          recommendedAction,
        });
      }
    }

    return detected;
  }

  // -------------------------------------------------------------
  // 4. Brute-Force Detection (Auth-integrated & Legitimate-user safe)
  // -------------------------------------------------------------
  public recordAuthAttempt(attempt: {
    srcIp: string;
    username: string;
    success: boolean;
    timestamp?: number;
  }): BruteForceEvent | null {
    const ip = (attempt.srcIp || '127.0.0.1').trim();
    const user = (attempt.username || 'unknown').toLowerCase().trim();
    const ts = attempt.timestamp || Date.now();

    if (attempt.success) {
      if (this.bruteForceConfig.protectLegitimateUsers) {
        this.recentLegitUsers.add(`${ip}_${user}`);
      }
      this.authWindow.delete(ip);
      return null;
    }

    const windowMs = this.bruteForceConfig.windowSeconds * 1000;
    const list = (this.authWindow.get(ip) || []).filter((a) => ts - a.ts <= windowMs);
    list.push({ ts, username: user, success: false });
    this.authWindow.set(ip, list);

    const distinctUsers = new Set(list.map((a) => a.username));
    const isProtectedIp = this.threatIntel.isProtectedIp(ip);
    const hasLegitHistory = this.bruteForceConfig.protectLegitimateUsers && this.recentLegitUsers.has(`${ip}_${user}`);

    if (list.length >= this.bruteForceConfig.maxFailedAttempts) {
      const patternType: BruteForceEvent['patternType'] =
        distinctUsers.size >= 3
          ? 'CREDENTIAL_STUFFING'
          : list.length >= this.bruteForceConfig.maxFailedAttempts * 2
            ? 'RAPID_AUTH_BURST'
            : 'SINGLE_TARGET_BRUTE_FORCE';

      const bypassBlock = isProtectedIp || hasLegitHistory;
      const cooldownExpiresAt = bypassBlock ? undefined : ts + this.bruteForceConfig.cooldownMinutes * 60_000;

      if (!bypassBlock && cooldownExpiresAt) {
        this.activeCooldowns.set(ip, {
          srcIp: ip,
          targetUsername: user,
          expiresAt: cooldownExpiresAt,
          reason: `${patternType}: ${list.length} failed logins within ${this.bruteForceConfig.windowSeconds}s`,
        });
      }

      const ev: BruteForceEvent = {
        id: `BF-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
        timestamp: ts,
        srcIp: ip,
        targetUsername: distinctUsers.size > 1 ? `${user} (+${distinctUsers.size - 1} others)` : user,
        failedAttempts: list.length,
        patternType,
        cooldownActive: !bypassBlock,
        cooldownExpiresAt,
        protectedUserBypassed: bypassBlock,
        severity: list.length >= 10 ? 'CRITICAL' : 'HIGH',
        evidence: bypassBlock
          ? `${list.length} failed logins recorded, but automatic IP block was skipped because IP/user is protected or recently verified.`
          : `${list.length} failed logins detected across ${distinctUsers.size} account(s) in ${this.bruteForceConfig.windowSeconds}s; ${this.bruteForceConfig.cooldownMinutes}m cooldown activated.`,
      };

      this.bruteForceEvents.unshift(ev);
      if (this.bruteForceEvents.length > 150) this.bruteForceEvents.pop();

      this.emitIdsAndAlert({
        category: 'BRUTE_FORCE',
        srcIp: ip,
        severity: ev.severity,
        confidence: Math.min(0.99, 0.75 + list.length * 0.03),
        title: `${patternType} targeting "${user}"`,
        evidence: [ev.evidence],
        recommendedAction: bypassBlock ? 'ALERT' : 'TEMPORARY_BLOCK',
      });

      return ev;
    }

    return null;
  }

  public analyzeAuthBatch(attempts: { srcIp: string; username: string; success: boolean; timestamp?: number }[]): BruteForceEvent[] {
    const events: BruteForceEvent[] = [];
    for (const a of attempts) {
      const ev = this.recordAuthAttempt(a);
      if (ev) events.push(ev);
    }
    return events;
  }

  // -------------------------------------------------------------
  // 5. Botnet Detection (Periodic Beaconing & Swarm Coordination)
  // -------------------------------------------------------------
  public analyzeBotnetSequence(input: {
    srcIp: string;
    dstIp: string;
    dstPort: number;
    timestampsSec: number[];
    peerHostsCount?: number;
  }): BotnetAnalysisResult {
    const timestamps = [...input.timestampsSec].sort((a, b) => a - b);
    const evidence: string[] = [];
    const dstPort = Number(input.dstPort || 0);

    if (timestamps.length < 4) {
      return {
        id: `BOT-${Date.now().toString(36).toUpperCase()}`,
        timestamp: Date.now(),
        srcIp: input.srcIp,
        dstIp: input.dstIp,
        dstPort,
        patternType: C2_PORTS.has(dstPort) ? 'KNOWN_C2_PORT' : 'INSUFFICIENT_DATA',
        meanIntervalSec: null,
        jitterCv: null,
        sampleCount: timestamps.length,
        confidence: C2_PORTS.has(dstPort) ? 0.68 : 0.2,
        severity: C2_PORTS.has(dstPort) ? 'MEDIUM' : 'LOW',
        evidence: [
          C2_PORTS.has(dstPort)
            ? `Outbound connection targets common C2/backdoor port ${dstPort}.`
            : `Only ${timestamps.length} callback timestamps supplied; >= 4 timestamps required for periodic beacon jitter calculation.`,
        ],
      };
    }

    const deltas: number[] = [];
    for (let i = 1; i < timestamps.length; i++) {
      const d = timestamps[i] - timestamps[i - 1];
      if (d > 0) deltas.push(d);
    }

    const mean = deltas.length > 0 ? deltas.reduce((s, v) => s + v, 0) / deltas.length : 0;
    const variance =
      deltas.length > 0 ? deltas.reduce((s, v) => s + Math.pow(v - mean, 2), 0) / deltas.length : 0;
    const std = Math.sqrt(variance);
    const cv = mean > 0 ? std / mean : 1;

    const iocHit = this.db.getIocRecords().find((r) => r.active && r.indicator === input.dstIp.toLowerCase());
    let patternType: BotnetAnalysisResult['patternType'] = 'NORMAL_TRAFFIC';
    let confidence = 0.2;
    let severity: BotnetAnalysisResult['severity'] = 'LOW';

    if (cv <= 0.22 && mean >= 2) {
      patternType = 'PERIODIC_BEACONING';
      confidence = Math.min(0.96, 0.8 + (0.22 - cv));
      severity = iocHit ? 'CRITICAL' : 'HIGH';
      evidence.push(
        `Low-jitter periodic C2 beaconing detected: mean interval ${mean.toFixed(1)}s, jitter CV=${cv.toFixed(3)} across ${timestamps.length} callbacks.`
      );
    }
    if ((input.peerHostsCount || 0) >= 3) {
      patternType = 'COORDINATED_SWARM';
      confidence = Math.max(confidence, 0.88);
      severity = 'HIGH';
      evidence.push(`${input.peerHostsCount} separate internal hosts contacted ${input.dstIp}:${dstPort} in synchronized sequence.`);
    }
    if (C2_PORTS.has(dstPort)) {
      if (patternType === 'NORMAL_TRAFFIC') patternType = 'KNOWN_C2_PORT';
      confidence = Math.max(confidence, 0.72);
      evidence.push(`Communication observed on known suspicious C2/relay port ${dstPort}.`);
    }
    if (iocHit) {
      confidence = Math.max(confidence, 0.94);
      severity = 'CRITICAL';
      evidence.push(`Destination ${input.dstIp} matches IOC database (${iocHit.category}).`);
    }
    if (evidence.length === 0) {
      evidence.push(`Irregular traffic timing (CV=${cv.toFixed(3)}) without C2 or swarm indicators.`);
    }

    const res: BotnetAnalysisResult = {
      id: `BOT-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      timestamp: Date.now(),
      srcIp: input.srcIp,
      dstIp: input.dstIp,
      dstPort,
      patternType,
      meanIntervalSec: Number(mean.toFixed(2)),
      jitterCv: Number(cv.toFixed(3)),
      sampleCount: timestamps.length,
      confidence: Number(confidence.toFixed(3)),
      severity,
      evidence,
    };

    this.botnetEvents.unshift(res);
    if (this.botnetEvents.length > 150) this.botnetEvents.pop();

    if (patternType !== 'NORMAL_TRAFFIC') {
      this.emitIdsAndAlert({
        category: 'BOTNET_BEACON',
        srcIp: input.srcIp,
        dstIp: input.dstIp,
        severity,
        confidence,
        title: `Botnet ${patternType} (${input.srcIp} -> ${input.dstIp}:${dstPort})`,
        evidence,
        recommendedAction: severity === 'CRITICAL' ? 'TEMPORARY_BLOCK' : 'ALERT',
      });
    }

    return res;
  }

  // -------------------------------------------------------------
  // 6. Malware Communication Detection (Network IOCs & DGA — NOT Endpoint AV)
  // -------------------------------------------------------------
  public async analyzeMalwareCommunication(input: {
    srcIp: string;
    destination: string;
    dstPort?: number;
  }): Promise<MalwareCommAnalysisResult> {
    const dest = (input.destination || '').trim().toLowerCase();
    if (!dest) throw new Error('Destination IP or domain is required.');

    const isIp = net.isIP(dest) !== 0;
    const iocs = this.db.getIocRecords().filter((r) => r.active);
    const matched = iocs.filter((r) => r.indicator === dest || dest.endsWith(`.${r.indicator}`));
    const matchedIocs = matched.map((m) => `${m.indicator} (${m.category})`);
    const evidence: string[] = [];
    let riskScore = 10;
    let dgaEntropyScore: number | null = null;
    let abuseIpDbScore: number | null = null;

    if (matched.length > 0) {
      riskScore += 75;
      evidence.push(`Destination matches known malicious IOC(s): ${matchedIocs.join(', ')}.`);
    }

    if (!isIp) {
      const primaryLabel = dest.split('.')[0] || dest;
      dgaEntropyScore = shannonEntropy(primaryLabel);
      if (primaryLabel.length >= 12 && dgaEntropyScore >= 3.55) {
        riskScore += 35;
        evidence.push(`High domain-label Shannon entropy (${dgaEntropyScore}) consistent with DGA malware callback domains.`);
      }
    } else {
      const rep = await this.threatIntel.checkIpReputation(dest);
      abuseIpDbScore = rep.abuseConfidenceScore;
      if (rep.abuseConfidenceScore !== null && rep.abuseConfidenceScore >= 50) {
        riskScore += Math.round(rep.abuseConfidenceScore * 0.6);
        evidence.push(`AbuseIPDB external score ${rep.abuseConfidenceScore}/100 (${rep.abuseTotalReports} reports).`);
      }
      if (rep.listStatus === 'BLACKLIST') {
        riskScore += 55;
        evidence.push('Destination IP is present on local security Blacklist.');
      }
    }

    if (input.dstPort && C2_PORTS.has(Number(input.dstPort))) {
      riskScore += 25;
      evidence.push(`Unusual outbound connection on C2/backdoor port ${input.dstPort}.`);
    }

    riskScore = Math.min(100, Math.max(0, riskScore));
    if (evidence.length === 0) {
      evidence.push('No IOC match, DGA entropy anomaly, or malicious IP reputation found for this outbound destination.');
    }

    const verdict: MalwareCommAnalysisResult['verdict'] =
      riskScore >= 70 ? 'KNOWN_MALICIOUS_C2' : riskScore >= 35 ? 'SUSPICIOUS_OUTBOUND' : 'CLEAN';

    const result: MalwareCommAnalysisResult = {
      id: `MALC-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      timestamp: Date.now(),
      srcIp: input.srcIp || 'Internal-Host',
      destination: dest,
      destinationType: isIp ? 'IP' : 'DOMAIN',
      dstPort: input.dstPort,
      verdict,
      riskScore,
      matchedIocs,
      dgaEntropyScore,
      abuseIpDbScore,
      evidence,
      scopeDisclaimer:
        'Network-level IOC & outbound C2 communication check only. Does NOT scan or clean endpoint host filesystems without a separate endpoint agent.',
    };

    this.malwareCommEvents.unshift(result);
    if (this.malwareCommEvents.length > 150) this.malwareCommEvents.pop();

    if (verdict !== 'CLEAN') {
      this.emitIdsAndAlert({
        category: 'MALWARE_C2',
        srcIp: result.srcIp,
        dstIp: dest,
        severity: verdict === 'KNOWN_MALICIOUS_C2' ? 'CRITICAL' : 'MEDIUM',
        confidence: riskScore / 100,
        title: `Malware Outbound Comms (${verdict}): ${dest}`,
        evidence,
        recommendedAction: verdict === 'KNOWN_MALICIOUS_C2' ? 'TEMPORARY_BLOCK' : 'ALERT',
      });
    }

    return result;
  }

  public addIoc(input: {
    indicator: string;
    indicatorType: 'IP' | 'DOMAIN';
    category: IocRecord['category'];
    severity: IocRecord['severity'];
    description: string;
    source?: string;
  }): IocRecord {
    const rec: IocRecord = {
      id: `IOC-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      indicator: input.indicator.trim().toLowerCase(),
      indicatorType: input.indicatorType,
      category: input.category,
      severity: input.severity,
      confidence: 0.9,
      source: input.source || 'SOC Administrator Entry',
      description: input.description || 'Manually added Threat IOC',
      active: true,
      createdAt: Date.now(),
    };
    this.db.upsertIocRecord(rec);
    return rec;
  }

  public recordInvestigation(input: {
    eventId: string;
    eventCategory: string;
    analystUsername: string;
    status: InvestigationRecord['status'];
    notes: string;
    actionTaken?: string;
  }): InvestigationRecord {
    const rec: InvestigationRecord = {
      id: `INV-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      timestamp: Date.now(),
      eventId: input.eventId,
      eventCategory: input.eventCategory,
      analystUsername: input.analystUsername,
      status: input.status,
      notes: input.notes,
      actionTaken: input.actionTaken,
    };
    this.db.insertInvestigationRecord(rec);
    this.db.updateIdsInvestigationStatus(input.eventId, input.status);
    return rec;
  }

  public getModuleSnapshots() {
    // Purge expired cooldowns
    const now = Date.now();
    for (const [k, v] of this.activeCooldowns.entries()) {
      if (v.expiresAt <= now) this.activeCooldowns.delete(k);
    }

    return {
      spoofingEvents: this.spoofingEvents,
      portScanEvents: this.portScanEvents,
      bruteForceEvents: this.bruteForceEvents,
      bruteForceConfig: this.bruteForceConfig,
      activeCooldowns: Array.from(this.activeCooldowns.values()),
      botnetEvents: this.botnetEvents,
      malwareCommEvents: this.malwareCommEvents,
      iocs: this.db.getIocRecords(),
      phishingHistory: this.db.getPhishingAnalyses(100),
      idsEvents: this.db.getIdsEvents(200),
      investigations: this.db.getInvestigationHistory(100),
    };
  }
}
