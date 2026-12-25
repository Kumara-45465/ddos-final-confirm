/**
 * IP Threat Forensics, Attack Taxonomy Classifier, and Traffic Fingerprinting Engine
 *
 * Strict Principles:
 * - Never claims to decrypt TLS/HTTPS traffic; HTTPS anomalies are inferred strictly from metadata.
 * - Never assigns fake geolocation or ISP metadata when unavailable.
 */

import { NetworkFlowRecord, AttackFingerprint, DDoSAttackCategory } from './types.ts';

export interface ForensicsResult {
  srcIp: string;
  dstIp: string;
  isMaskedOrSpoofed: boolean;
  maskingType: 'DIRECT' | 'TOR_NODE' | 'RESIDENTIAL_PROXY' | 'SPOOFED_IP_TTL_ANOMALY' | 'FORWARDED_HEADER_CHAIN';
  suspectOriginLabel: string;
  unmaskedRealIp: string;
  threatScore: number;
  country: string;
  isp: string;
  anomalyReason: string;
  attackClassification: DDoSAttackCategory;
  httpsMetadataOnly: boolean;
  firewallIptablesRule: string;
  firewallNftablesRule: string;
  firewallWindowsRule: string;
  firewallDropRule: string;
  nullRouteRule: string;
  fingerprint: AttackFingerprint;
  explainabilityReasons: string[];
}

const TOR_EXIT_NODES = ['185.220.101.', '185.220.102.', '109.70.100.', '51.15.43.', '198.96.155.'];
const RESIDENTIAL_PROXY_POOLS = ['104.28.19.', '162.158.12.', '172.69.22.', '194.26.29.', '45.142.214.'];

const activeFingerprints: Map<string, AttackFingerprint> = new Map();

export class IpForensicsEngine {
  /**
   * Infer granular DDoS attack classification from observable flow & header metadata
   */
  public static inferAttackCategory(record: NetworkFlowRecord): {
    category: DDoSAttackCategory;
    httpsMetadataOnly: boolean;
  } {
    if (record.actualLabel === 0 && (!record.attackType || record.attackType === 'BENIGN')) {
      return { category: 'BENIGN', httpsMetadataOnly: false };
    }

    const explicit = (record.attackType || '').toUpperCase();
    const dstPort = record.dstPort || 0;
    const proto = record.protocol;
    const syn = record.tcpFlags?.syn || 0;
    const synAck = record.tcpFlags?.synAck || 0;
    const ack = record.tcpFlags?.ack || 0;
    const rst = record.tcpFlags?.rst || 0;

    if (explicit.includes('HTTPS') || explicit.includes('TLS') || dstPort === 443) {
      if (record.actualLabel === 1 || explicit.includes('ANOMALY')) {
        return { category: 'HTTPS_METADATA_ANOMALY', httpsMetadataOnly: true };
      }
    }
    if (explicit.includes('SYN')) return { category: 'SYN_FLOOD', httpsMetadataOnly: false };
    if (explicit.includes('DNS') || explicit.includes('AMP') || dstPort === 53) {
      if (proto === 17 && (record.totalBwdBytes > record.totalFwdBytes * 5 || explicit.includes('DNS'))) {
        return { category: 'DNS_AMPLIFICATION', httpsMetadataOnly: false };
      }
    }
    if (explicit.includes('UDP') || proto === 17) return { category: 'UDP_FLOOD', httpsMetadataOnly: false };
    if (explicit.includes('ICMP') || proto === 1) return { category: 'ICMP_FLOOD', httpsMetadataOnly: false };
    if (explicit.includes('HTTP') || dstPort === 80 || dstPort === 8080) {
      return { category: 'HTTP_FLOOD', httpsMetadataOnly: false };
    }
    if (explicit.includes('SLOW') || explicit.includes('LOW_RATE')) {
      return { category: 'LOW_RATE_ATTACK', httpsMetadataOnly: false };
    }
    if (explicit.includes('EXHAUST') || (proto === 6 && syn > 50 && syn > ack * 2 && record.flowDuration > 10_000_000)) {
      return { category: 'TCP_CONNECTION_EXHAUSTION', httpsMetadataOnly: false };
    }
    if (explicit.includes('DISTRIBUTED')) return { category: 'DISTRIBUTED_ATTACK', httpsMetadataOnly: false };
    if (explicit.includes('VOLUMETRIC')) return { category: 'VOLUMETRIC_ATTACK', httpsMetadataOnly: false };

    // Heuristic inference when label was generic ('DoS Attack' / '1')
    if (proto === 6 && syn > 0 && syn > synAck * 1.8) {
      return { category: 'SYN_FLOOD', httpsMetadataOnly: false };
    }
    if (proto === 6 && rst > syn * 2) {
      return { category: 'TCP_CONNECTION_EXHAUSTION', httpsMetadataOnly: false };
    }
    if (record.packetsPerSec > 500) {
      return { category: 'VOLUMETRIC_ATTACK', httpsMetadataOnly: false };
    }
    if (record.packetsPerSec > 0 && record.packetsPerSec < 5 && record.flowDuration > 20_000_000) {
      return { category: 'LOW_RATE_ATTACK', httpsMetadataOnly: false };
    }

    return {
      category: record.actualLabel === 1 ? 'UNKNOWN_ATTACK' : 'SUSPICIOUS_ANOMALY',
      httpsMetadataOnly: dstPort === 443,
    };
  }

  public static analyzeFlow(record: NetworkFlowRecord): ForensicsResult {
    const srcIp = record.srcIp || 'Unavailable (Time-Window Aggregate)';
    const dstIp = record.dstIp || 'Unavailable';
    const isAttack = record.actualLabel === 1;
    const { category, httpsMetadataOnly } = this.inferAttackCategory(record);

    let isMaskedOrSpoofed = false;
    let maskingType: ForensicsResult['maskingType'] = 'DIRECT';
    let suspectOriginLabel =
      record.granularity === 'TIME_WINDOW_5S'
        ? 'Aggregated 5s network window telemetry'
        : 'Direct network flow origin';
    let anomalyReason = 'Observable telemetry matches baseline routing characteristics.';
    const country = record.geoCountry || 'Unresolved';
    let isp = record.isp || 'Unresolved';
    const explainabilityReasons: string[] = [];

    if (record.ttl !== undefined && record.expectedTtl !== undefined) {
      const hopDiff = Math.abs(record.expectedTtl - record.ttl);
      if (hopDiff > 35 || record.ttl < 15) {
        isMaskedOrSpoofed = true;
        maskingType = 'SPOOFED_IP_TTL_ANOMALY';
        suspectOriginLabel = 'Source IP appears potentially spoofed/masked';
        anomalyReason = `Observed TTL ${record.ttl} deviates from expected ${record.expectedTtl}.`;
        explainabilityReasons.push(`TTL inconsistency (${record.ttl} received vs ${record.expectedTtl} expected).`);
      }
    }

    if (!isMaskedOrSpoofed && TOR_EXIT_NODES.some((prefix) => srcIp.startsWith(prefix))) {
      isMaskedOrSpoofed = true;
      maskingType = 'TOR_NODE';
      suspectOriginLabel = 'Tor Exit Relay prefix';
      anomalyReason = 'Source IP matches Tor exit relay prefix.';
      isp = record.isp || 'Tor Exit Relay';
      explainabilityReasons.push('Source IP matches known Tor exit relay consensus prefix.');
    }

    if (!isMaskedOrSpoofed && RESIDENTIAL_PROXY_POOLS.some((prefix) => srcIp.startsWith(prefix))) {
      isMaskedOrSpoofed = true;
      maskingType = 'RESIDENTIAL_PROXY';
      suspectOriginLabel = 'Proxy / CDN Edge prefix';
      anomalyReason = 'Source IP matches known proxy forwarding range.';
      explainabilityReasons.push('Source IP belongs to an anonymizing/CDN proxy prefix.');
    }

    if (httpsMetadataOnly) {
      explainabilityReasons.push(
        'HTTPS/TLS metadata anomaly detected on port 443 via packet timing & handshake counts (encrypted payload NOT decrypted).'
      );
    }

    if (record.packetsPerSec > 120) {
      explainabilityReasons.push(
        `Packet rate ${record.packetsPerSec.toFixed(1)} pkts/sec exceeds normal baseline threshold.`
      );
    }

    const syn = record.tcpFlags?.syn || 0;
    const synAck = record.tcpFlags?.synAck || 0;
    const ack = record.tcpFlags?.ack || 0;
    if (syn > 5 && syn > synAck * 1.5 && ack < syn * 2) {
      explainabilityReasons.push(
        `SYN handshake imbalance detected (SYN=${syn}, SYN-ACK=${synAck}, ACK=${ack}).`
      );
    }

    if (explainabilityReasons.length === 0) {
      explainabilityReasons.push(
        isAttack
          ? `Flow classified as ${category} based on multi-feature threshold deviation.`
          : 'Standard traffic counters within expected operating baseline.'
      );
    }

    let threatScore = isAttack ? 78 : 10;
    if (isAttack && record.packetsPerSec > 200) threatScore += 12;
    if (isAttack && isMaskedOrSpoofed) threatScore += 8;
    if (!isAttack && isMaskedOrSpoofed) threatScore = 28;
    threatScore = Math.min(100, Math.max(5, threatScore));

    const safeTarget = /^(\d{1,3}\.){3}\d{1,3}$/.test(srcIp) ? srcIp : '<target-ip>';
    const firewallIptablesRule = `iptables -A INPUT -s ${safeTarget} -j DROP`;
    const firewallNftablesRule = `nft add rule inet filter input ip saddr ${safeTarget} drop`;
    const firewallWindowsRule = `New-NetFirewallRule -DisplayName "SentinelBlock-${safeTarget}" -Direction Inbound -RemoteAddress ${safeTarget} -Action Block`;
    const firewallDropRule = firewallIptablesRule;
    const nullRouteRule = `ip route add blackhole ${safeTarget}/32`;

    const fingerprint = this.correlateFingerprint(record, srcIp, threatScore, category);

    return {
      srcIp,
      dstIp,
      isMaskedOrSpoofed,
      maskingType,
      suspectOriginLabel,
      unmaskedRealIp: record.unmaskedRealIp || srcIp,
      threatScore,
      country,
      isp,
      anomalyReason,
      attackClassification: category,
      httpsMetadataOnly,
      firewallIptablesRule,
      firewallNftablesRule,
      firewallWindowsRule,
      firewallDropRule,
      nullRouteRule,
      fingerprint,
      explainabilityReasons,
    };
  }

  public static correlateFingerprint(
    record: NetworkFlowRecord,
    srcIp: string,
    threatScore: number,
    resolvedCategory?: DDoSAttackCategory
  ): AttackFingerprint {
    const attackType = resolvedCategory || record.attackType || (record.actualLabel === 1 ? 'SYN_FLOOD' : 'BENIGN');
    const protoStr = record.protocol === 6 ? 'TCP' : record.protocol === 17 ? 'UDP' : 'ICMP';

    let fpPrefix = 'BENIGN-STREAM-01';
    if (record.actualLabel === 1) {
      if (attackType.includes('SYN')) fpPrefix = 'SYN-BURST-07';
      else if (attackType.includes('UDP')) fpPrefix = 'UDP-FLOOD-04';
      else if (attackType.includes('DNS')) fpPrefix = 'DNS-AMP-03';
      else if (attackType.includes('HTTPS')) fpPrefix = 'TLS-META-05';
      else if (attackType.includes('HTTP') || attackType.includes('LOW')) fpPrefix = 'APP-HTTP-02';
      else fpPrefix = 'DIST-ATTACK-09';
    }

    const existing = activeFingerprints.get(fpPrefix);
    const now = Date.now();
    const packetCount = (record.totalFwdPackets || 0) + (record.totalBwdPackets || 0);

    if (existing) {
      existing.totalPackets += packetCount;
      existing.lastSeen = now;
      if (srcIp && !srcIp.startsWith('Unavailable') && !existing.sampleIps.includes(srcIp)) {
        existing.sampleIps.push(srcIp);
        if (existing.sampleIps.length > 25) existing.sampleIps.shift();
        existing.relatedSourcesCount = Math.max(existing.relatedSourcesCount + 1, existing.sampleIps.length);
      }
      existing.attackConfidence = Math.min(99.8, Math.max(existing.attackConfidence, threatScore));
      return existing;
    }

    const newFp: AttackFingerprint = {
      id: fpPrefix,
      attackType,
      relatedSourcesCount: 1,
      totalPackets: packetCount,
      attackConfidence: threatScore,
      status: record.actualLabel === 1 ? 'ACTIVE' : 'RESOLVED',
      firstSeen: now,
      lastSeen: now,
      protocol: protoStr,
      characteristics: `${protoStr} rate=${record.packetsPerSec.toFixed(1)}pps, SYN=${record.tcpFlags?.syn || 0}, ACK=${record.tcpFlags?.ack || 0}`,
      sampleIps: srcIp && !srcIp.startsWith('Unavailable') ? [srcIp] : [],
    };

    activeFingerprints.set(fpPrefix, newFp);
    return newFp;
  }

  public static getAllFingerprints(): AttackFingerprint[] {
    return Array.from(activeFingerprints.values());
  }
}
