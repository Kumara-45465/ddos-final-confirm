import {
  AttackSeverityLevel,
  BehavioralClusterSummary,
  DistributedAttackPattern,
  DistributedTrafficEvent,
  DistributedWindowTelemetry,
} from './types.ts';

export const DISTRIBUTED_STATE_FEATURE_NAMES = [
  'globalRpsNorm',             // 0: Aggregated requests/sec across all sources
  'uniqueSrcIpsNorm',          // 1: Unique source IP count in sliding window
  'newIpArrivalRateNorm',      // 2: Rate of unseen source IPs appearing (catches IP rotation & swarms)
  'meanPerIpRpsNorm',          // 3: Average per-IP request rate (stays low in Scenario D 1000-IP swarm)
  'maxPerIpRpsNorm',           // 4: Peak per-IP request rate (spikes in Scenario A single-IP flood)
  'trafficVolumeNorm',         // 5: Global byte throughput
  'synPacketRatio',            // 6: Global SYN ratio
  'udpTrafficRatio',           // 7: Global UDP ratio
  'httpRequestFreqNorm',       // 8: Global HTTP request intensity
  'failedConnectionRatio',     // 9: Failed / incomplete connection ratio
  'packetSizeUniformity',      // 10: 1 - CV(packetSizes): high uniformity across distinct IPs indicates bot coordination
  'trafficBurstIntensity',     // 11: Peak 1s burst vs baseline window mean
  'historicalAttackScore',     // 12: Exponential moving average of recent malicious window intensity
  'currentNetworkLoad',        // 13: Overall link/server saturation [0, 1]
  'ipRotationVelocity',        // 14: Fraction of one-shot/transient source IPs rotating rapidly
  'subnetDiversity',           // 15: Normalized entropy across /24 subnets (never condemns shared subnets alone)
  'destinationConcentration',  // 16: Focus on specific dstIp:dstPort/endpoint
  'behavioralSimilarity',      // 17: Cross-IP signature uniformity (timing + UA/endpoint + packet size)
] as const;

export const DISTRIBUTED_STATE_DIM = DISTRIBUTED_STATE_FEATURE_NAMES.length; // 18

function getSubnetPrefix(ip: string): string {
  if (ip.includes('.')) {
    const p = ip.split('.');
    return p.length === 4 ? `${p[0]}.${p[1]}.${p[2]}.0/24` : 'unknown/24';
  }
  const segs = ip.split(':').slice(0, 3);
  return segs.join(':') + '::/48';
}

function clamp01(v: number): number {
  if (!Number.isFinite(v)) return 0;
  return Math.max(0, Math.min(1, v));
}

function shannonEntropy(counts: number[]): number {
  const total = counts.reduce((a, b) => a + b, 0);
  if (total <= 0 || counts.length <= 1) return 0;
  let h = 0;
  for (const c of counts) {
    if (c <= 0) continue;
    const p = c / total;
    h -= p * Math.log2(p);
  }
  const maxH = Math.log2(counts.length);
  return maxH > 0 ? h / maxH : 0;
}

/**
 * Multi-IP Behavioral Correlation & Sliding Time-Window Feature Extractor.
 * Uses privacy-conscious aggregated behavioral signals instead of memorizing raw IP addresses,
 * enabling detection of IP rotation (Scenario C) and 1,000-IP low-rate swarms (Scenario D).
 */
export class DistributedBehavioralCorrelator {
  private seenIpsRecent: Set<string> = new Set();
  private historicalAttackEma = 0;
  private baselineMeanRps = 60;
  private windowCounter = 0;

  public reset(): void {
    this.seenIpsRecent.clear();
    this.historicalAttackEma = 0;
    this.baselineMeanRps = 60;
    this.windowCounter = 0;
  }

  public analyzeWindow(
    events: DistributedTrafficEvent[],
    windowDurationSec = 5.0,
    updateHistory = true
  ): DistributedWindowTelemetry {
    this.windowCounter += 1;
    const now = events.length > 0 ? events[events.length - 1].timestamp : Date.now();
    const safeDur = Math.max(0.5, windowDurationSec);
    const total = events.length;

    if (total === 0) {
      const zeros = new Array(DISTRIBUTED_STATE_DIM).fill(0);
      return {
        windowId: `WIN-${this.windowCounter}`,
        timestamp: now,
        windowDurationSec: safeDur,
        totalIncomingRequests: 0,
        globalRequestsPerSec: 0,
        bytesPerSec: 0,
        uniqueSourceIps: 0,
        suspiciousSourceCount: 0,
        newIpArrivalRate: 0,
        meanPerIpRps: 0,
        maxPerIpRps: 0,
        synPacketRatio: 0,
        udpTrafficRatio: 0,
        httpRequestFrequency: 0,
        failedConnectionRatio: 0,
        packetSizeCv: 0,
        trafficBurstIntensity: 0,
        historicalAttackScore: this.historicalAttackEma,
        currentNetworkLoad: 0,
        ipRotationVelocity: 0,
        subnetDiversity: 0,
        destinationConcentration: 0,
        behavioralSimilarity: 0,
        interArrivalSimilarity: 0,
        normalizedState18: zeros,
        inferredPattern: 'BENIGN_BASELINE',
        severity: 'Normal',
        clusters: [],
        sharedSubnetsObserved: [],
      };
    }

    const perIpCounts = new Map<string, number>();
    const perIpFailed = new Map<string, number>();
    const perIpBytes = new Map<string, number>();
    const subnetIps = new Map<string, Set<string>>();
    const subnetReqs = new Map<string, number>();
    const subnetBenignPresence = new Map<string, boolean>();
    const dstTargetCounts = new Map<string, number>();
    const signatureBuckets = new Map<string, { ips: Set<string>; reqs: number; failed: number; syn: number; udp: number; http: number }>();

    let totalBytes = 0;
    let synCount = 0;
    let udpCount = 0;
    let httpCount = 0;
    let failedCount = 0;
    let newIpCount = 0;

    const packetSizes: number[] = [];
    const timestamps: number[] = [];
    const secBuckets = new Map<number, number>();

    for (const ev of events) {
      totalBytes += ev.bytes;
      packetSizes.push(ev.bytes);
      timestamps.push(ev.timestamp);
      const secKey = Math.floor(ev.timestamp / 1000);
      secBuckets.set(secKey, (secBuckets.get(secKey) || 0) + 1);

      if (ev.synFlag && !ev.ackFlag) synCount += 1;
      if (ev.protocol === 17) udpCount += 1;
      if (ev.httpRequest) httpCount += 1;
      if (ev.failedConn || ev.rstFlag) failedCount += 1;

      perIpCounts.set(ev.srcIp, (perIpCounts.get(ev.srcIp) || 0) + 1);
      perIpBytes.set(ev.srcIp, (perIpBytes.get(ev.srcIp) || 0) + ev.bytes);
      if (ev.failedConn) {
        perIpFailed.set(ev.srcIp, (perIpFailed.get(ev.srcIp) || 0) + 1);
      }

      if (!this.seenIpsRecent.has(ev.srcIp)) {
        newIpCount += 1;
        if (updateHistory) {
          this.seenIpsRecent.add(ev.srcIp);
        }
      }

      const subnet = getSubnetPrefix(ev.srcIp);
      if (!subnetIps.has(subnet)) subnetIps.set(subnet, new Set());
      subnetIps.get(subnet)!.add(ev.srcIp);
      subnetReqs.set(subnet, (subnetReqs.get(subnet) || 0) + 1);
      if (!ev.failedConn && ev.ackFlag && (ev.userAgentHash || '').startsWith('ua-legit')) {
        subnetBenignPresence.set(subnet, true);
      }

      const dstKey = `${ev.dstIp}:${ev.dstPort}${ev.endpoint ? ev.endpoint : ''}`;
      dstTargetCounts.set(dstKey, (dstTargetCounts.get(dstKey) || 0) + 1);

      // Quantized behavioral signature independent of raw IP address
      const sizeBucket = Math.round(ev.bytes / 32) * 32;
      const sigKey = `${ev.protocol}:${ev.dstPort}:${sizeBucket}:${ev.synFlag && !ev.ackFlag ? 'S' : 'N'}:${ev.userAgentHash || 'none'}`;
      let bucket = signatureBuckets.get(sigKey);
      if (!bucket) {
        bucket = { ips: new Set(), reqs: 0, failed: 0, syn: 0, udp: 0, http: 0 };
        signatureBuckets.set(sigKey, bucket);
      }
      bucket.ips.add(ev.srcIp);
      bucket.reqs += 1;
      if (ev.failedConn) bucket.failed += 1;
      if (ev.synFlag && !ev.ackFlag) bucket.syn += 1;
      if (ev.protocol === 17) bucket.udp += 1;
      if (ev.httpRequest) bucket.http += 1;
    }

    if (updateHistory && this.seenIpsRecent.size > 20000) {
      // Bound sliding IP memory cleanly
      const keep = Array.from(this.seenIpsRecent).slice(-8000);
      this.seenIpsRecent = new Set(keep);
    }

    const globalRps = total / safeDur;
    const bytesPerSec = totalBytes / safeDur;
    const uniqueSourceIps = perIpCounts.size;
    const newIpArrivalRate = newIpCount / safeDur;
    const meanPerIpRps = globalRps / Math.max(1, uniqueSourceIps);

    let maxIpCount = 0;
    let transientIps = 0;
    let suspiciousIps = 0;

    for (const [ip, cnt] of perIpCounts.entries()) {
      if (cnt > maxIpCount) maxIpCount = cnt;
      if (cnt <= 2) transientIps += 1;
      const failRatioIp = (perIpFailed.get(ip) || 0) / cnt;
      const ipRps = cnt / safeDur;
      if (ipRps > 25 || failRatioIp > 0.55) {
        suspiciousIps += 1;
      }
    }
    const maxPerIpRps = maxIpCount / safeDur;

    const synPacketRatio = synCount / total;
    const udpTrafficRatio = udpCount / total;
    const httpRequestFrequency = httpCount / safeDur;
    const failedConnectionRatio = failedCount / total;

    // Packet size CV & uniformity across sources
    const meanSize = totalBytes / total;
    const sizeVariance =
      packetSizes.reduce((s, v) => s + Math.pow(v - meanSize, 2), 0) / Math.max(1, packetSizes.length);
    const packetSizeStd = Math.sqrt(sizeVariance);
    const packetSizeCv = meanSize > 0 ? Math.min(2.0, packetSizeStd / meanSize) : 0;
    const packetSizeUniformity = clamp01(1 - packetSizeCv);

    // Burst intensity: peak 1-second slice vs window average
    const peak1s = secBuckets.size > 0 ? Math.max(...secBuckets.values()) : globalRps;
    const burstRatio = globalRps > 0 ? peak1s / Math.max(1, this.baselineMeanRps) : 0;
    const trafficBurstIntensity = clamp01(Math.log10(1 + burstRatio) / 2.2);

    // Inter-arrival timing similarity (coordinated bots fire on tight cadence)
    timestamps.sort((a, b) => a - b);
    const gaps: number[] = [];
    for (let i = 1; i < timestamps.length; i++) {
      gaps.push(Math.max(0, timestamps[i] - timestamps[i - 1]));
    }
    let interArrivalSimilarity = 0.3;
    if (gaps.length >= 4) {
      const meanGap = gaps.reduce((a, b) => a + b, 0) / gaps.length;
      const gapVar = gaps.reduce((s, g) => s + Math.pow(g - meanGap, 2), 0) / gaps.length;
      const gapCv = meanGap > 0 ? Math.sqrt(gapVar) / meanGap : 1;
      interArrivalSimilarity = clamp01(1 - Math.min(1, gapCv / 1.5));
    }

    // IP rotation velocity: combination of new unseen IP ratio + transient 1-2 shot IP proportion
    const unseenFraction = uniqueSourceIps > 0 ? Math.min(1, newIpCount / uniqueSourceIps) : 0;
    const transientFraction = uniqueSourceIps > 0 ? transientIps / uniqueSourceIps : 0;
    const ipRotationVelocity = clamp01(0.55 * unseenFraction + 0.45 * transientFraction);

    // Subnet diversity across /24s
    const subnetDiversity = shannonEntropy(Array.from(subnetReqs.values()));

    // Destination concentration (Herfindahl index over targets)
    let hhi = 0;
    for (const c of dstTargetCounts.values()) {
      const share = c / total;
      hhi += share * share;
    }
    const destinationConcentration = clamp01(hhi);

    // Behavioral similarity across multi-IP clusters
    let largestSigCluster = 0;
    const clusters: BehavioralClusterSummary[] = [];
    for (const [sigKey, b] of signatureBuckets.entries()) {
      if (b.reqs > largestSigCluster) largestSigCluster = b.reqs;
      if (b.ips.size >= 3 && b.reqs >= 15) {
        const failRate = b.failed / b.reqs;
        const simScore = clamp01(0.45 * (b.reqs / total) + 0.35 * packetSizeUniformity + 0.2 * destinationConcentration);
        const isCoordinatedAttack = failRate > 0.35 || b.syn / b.reqs > 0.5 || b.udp / b.reqs > 0.6 || (b.ips.size >= 15 && b.reqs / total > 0.45 && packetSizeUniformity > 0.72);
        if (isCoordinatedAttack) {
          suspiciousIps = Math.max(suspiciousIps, b.ips.size);
          let clusterPattern: DistributedAttackPattern = 'MULTI_IP_FLOOD';
          if (ipRotationVelocity > 0.65 && b.ips.size >= 20) clusterPattern = 'IP_ROTATION_ATTACK';
          else if (b.ips.size >= 60 && b.reqs / b.ips.size / safeDur < 5) clusterPattern = 'LOW_RATE_DISTRIBUTED_SWARM';
          else if (b.syn / b.reqs > 0.55) clusterPattern = 'DISTRIBUTED_SYN_FLOOD';
          else if (b.udp / b.reqs > 0.65) clusterPattern = 'DISTRIBUTED_UDP_FLOOD';
          else if (b.http / b.reqs > 0.65) clusterPattern = 'DISTRIBUTED_HTTP_FLOOD';

          const topSubnet = Array.from(subnetReqs.entries()).sort((a, b2) => b2[1] - a[1])[0]?.[0] || 'mixed/24';
          clusters.push({
            clusterId: `CLU-${this.windowCounter}-${clusters.length + 1}`,
            pattern: clusterPattern,
            uniqueSourceIps: b.ips.size,
            uniqueSubnets: subnetIps.size,
            topSubnet,
            avgPerIpRps: Number((b.reqs / b.ips.size / safeDur).toFixed(2)),
            combinedRps: Number((b.reqs / safeDur).toFixed(1)),
            behavioralSimilarity: Number(simScore.toFixed(3)),
            destinationConcentration: Number(destinationConcentration.toFixed(3)),
            ipRotationVelocity: Number(ipRotationVelocity.toFixed(3)),
            confidence: Number(Math.min(0.99, 0.65 + simScore * 0.34).toFixed(3)),
            evidence: [
              `Signature ${sigKey}: ${b.ips.size} distinct IPs generating ${(b.reqs / safeDur).toFixed(1)} req/s`,
              `Packet size uniformity ${(packetSizeUniformity * 100).toFixed(0)}%, failure rate ${(failRate * 100).toFixed(1)}%`,
            ],
            topCandidateIps: Array.from(b.ips).slice(0, 8),
            sharedSubnetBenignCaution: Array.from(subnetBenignPresence.values()).some(Boolean),
          });
        }
      }
    }

    const dominantClusterShare = total > 0 ? largestSigCluster / total : 0;
    const behavioralSimilarity = clamp01(0.5 * dominantClusterShare + 0.3 * packetSizeUniformity + 0.2 * interArrivalSimilarity);
    const currentNetworkLoad = clamp01(Math.log10(1 + globalRps) / 3.4);

    // Infer distributed attack pattern cleanly
    const { inferredPattern, severity, windowSuspicion } = this.classifyWindowPattern({
      globalRps,
      uniqueSourceIps,
      newIpArrivalRate,
      meanPerIpRps,
      maxPerIpRps,
      synPacketRatio,
      udpTrafficRatio,
      httpRequestFrequency,
      failedConnectionRatio,
      packetSizeUniformity,
      ipRotationVelocity,
      destinationConcentration,
      behavioralSimilarity,
    });

    const historicalAttackScore = clamp01(this.historicalAttackEma);
    if (updateHistory) {
      this.historicalAttackEma = 0.72 * this.historicalAttackEma + 0.28 * windowSuspicion;
      if (windowSuspicion < 0.25) {
        this.baselineMeanRps = 0.85 * this.baselineMeanRps + 0.15 * Math.max(20, globalRps);
      }
    }

    // Build normalized 18-dimensional privacy-conscious state vector in [0, 1]
    const normalizedState18 = [
      clamp01(Math.log10(1 + globalRps) / 3.5),
      clamp01(Math.log10(1 + uniqueSourceIps) / 3.3),
      clamp01(Math.log10(1 + newIpArrivalRate) / 2.8),
      clamp01(Math.log10(1 + meanPerIpRps) / 2.5),
      clamp01(Math.log10(1 + maxPerIpRps) / 3.2),
      clamp01(Math.log10(1 + bytesPerSec) / 7.5),
      clamp01(synPacketRatio),
      clamp01(udpTrafficRatio),
      clamp01(Math.log10(1 + httpRequestFrequency) / 3.2),
      clamp01(failedConnectionRatio),
      clamp01(packetSizeUniformity),
      clamp01(trafficBurstIntensity),
      clamp01(historicalAttackScore),
      clamp01(currentNetworkLoad),
      clamp01(ipRotationVelocity),
      clamp01(subnetDiversity),
      clamp01(destinationConcentration),
      clamp01(behavioralSimilarity),
    ];

    const sharedSubnetsObserved = Array.from(subnetIps.entries())
      .map(([subnet, ips]) => ({
        subnet,
        uniqueIps: ips.size,
        totalRequests: subnetReqs.get(subnet) || 0,
        benignMixed: Boolean(subnetBenignPresence.get(subnet)),
      }))
      .sort((a, b) => b.totalRequests - a.totalRequests)
      .slice(0, 6);

    return {
      windowId: `WIN-${this.windowCounter}`,
      timestamp: now,
      windowDurationSec: safeDur,
      totalIncomingRequests: total,
      globalRequestsPerSec: Number(globalRps.toFixed(1)),
      bytesPerSec: Number(bytesPerSec.toFixed(1)),
      uniqueSourceIps,
      suspiciousSourceCount: suspiciousIps,
      newIpArrivalRate: Number(newIpArrivalRate.toFixed(2)),
      meanPerIpRps: Number(meanPerIpRps.toFixed(2)),
      maxPerIpRps: Number(maxPerIpRps.toFixed(2)),
      synPacketRatio: Number(synPacketRatio.toFixed(3)),
      udpTrafficRatio: Number(udpTrafficRatio.toFixed(3)),
      httpRequestFrequency: Number(httpRequestFrequency.toFixed(1)),
      failedConnectionRatio: Number(failedConnectionRatio.toFixed(3)),
      packetSizeCv: Number(packetSizeCv.toFixed(3)),
      trafficBurstIntensity: Number(trafficBurstIntensity.toFixed(3)),
      historicalAttackScore: Number(historicalAttackScore.toFixed(3)),
      currentNetworkLoad: Number(currentNetworkLoad.toFixed(3)),
      ipRotationVelocity: Number(ipRotationVelocity.toFixed(3)),
      subnetDiversity: Number(subnetDiversity.toFixed(3)),
      destinationConcentration: Number(destinationConcentration.toFixed(3)),
      behavioralSimilarity: Number(behavioralSimilarity.toFixed(3)),
      interArrivalSimilarity: Number(interArrivalSimilarity.toFixed(3)),
      normalizedState18,
      inferredPattern,
      severity,
      clusters,
      sharedSubnetsObserved,
    };
  }

  private classifyWindowPattern(m: {
    globalRps: number;
    uniqueSourceIps: number;
    newIpArrivalRate: number;
    meanPerIpRps: number;
    maxPerIpRps: number;
    synPacketRatio: number;
    udpTrafficRatio: number;
    httpRequestFrequency: number;
    failedConnectionRatio: number;
    packetSizeUniformity: number;
    ipRotationVelocity: number;
    destinationConcentration: number;
    behavioralSimilarity: number;
  }): { inferredPattern: DistributedAttackPattern; severity: AttackSeverityLevel; windowSuspicion: number } {
    // Legitimate high-demand flash crowd check:
    // High RPS & unique IPs, BUT low failed connections, low SYN-without-ACK ratio, diverse packet sizes & destinations
    const isFlashCrowdLegit =
      m.globalRps >= 40 &&
      m.failedConnectionRatio < 0.14 &&
      m.synPacketRatio < 0.25 &&
      m.udpTrafficRatio < 0.35 &&
      m.behavioralSimilarity < 0.62 &&
      m.packetSizeUniformity < 0.72;

    if (m.globalRps < 20 && m.failedConnectionRatio < 0.2 && m.maxPerIpRps < 15) {
      return { inferredPattern: 'BENIGN_BASELINE', severity: 'Normal', windowSuspicion: 0.05 };
    }

    if (isFlashCrowdLegit && m.maxPerIpRps < 20) {
      return { inferredPattern: 'LEGITIMATE_FLASH_CROWD', severity: 'Normal', windowSuspicion: 0.1 };
    }

    // Scenario A: Single-IP massive flood
    if (m.uniqueSourceIps <= 3 && m.maxPerIpRps >= 35) {
      return {
        inferredPattern: 'SINGLE_IP_FLOOD',
        severity: m.globalRps > 200 ? 'Critical' : 'High',
        windowSuspicion: 0.92,
      };
    }

    // Scenario D (Massive 750+ low-rate swarm even on cold-start window)
    if (
      m.uniqueSourceIps >= 750 &&
      m.maxPerIpRps < 2.0 &&
      m.globalRps >= 60 &&
      (m.behavioralSimilarity >= 0.6 || m.failedConnectionRatio >= 0.25 || m.destinationConcentration >= 0.55)
    ) {
      return {
        inferredPattern: 'LOW_RATE_DISTRIBUTED_SWARM',
        severity: m.globalRps > 200 ? 'Critical' : 'High',
        windowSuspicion: 0.93,
      };
    }

    // Scenario C: Rapid IP rotation attack (high unseen IP churn + high behavioral uniformity + destination focus)
    if (
      m.ipRotationVelocity >= 0.65 &&
      m.newIpArrivalRate >= 8 &&
      (m.failedConnectionRatio >= 0.25 || m.behavioralSimilarity >= 0.65 || m.synPacketRatio >= 0.4)
    ) {
      return {
        inferredPattern: 'IP_ROTATION_ATTACK',
        severity: m.globalRps > 150 ? 'Critical' : 'High',
        windowSuspicion: 0.95,
      };
    }

    // Scenario D (Smaller 50-749 low-rate distributed swarm)
    if (
      m.uniqueSourceIps >= 50 &&
      m.meanPerIpRps < 5 &&
      m.globalRps >= 60 &&
      (m.behavioralSimilarity >= 0.6 || m.failedConnectionRatio >= 0.25 || m.destinationConcentration >= 0.55)
    ) {
      return {
        inferredPattern: 'LOW_RATE_DISTRIBUTED_SWARM',
        severity: m.globalRps > 200 ? 'Critical' : 'High',
        windowSuspicion: 0.93,
      };
    }

    // Protocol-specific distributed floods
    if (m.synPacketRatio >= 0.45 && m.failedConnectionRatio >= 0.35) {
      return {
        inferredPattern: 'DISTRIBUTED_SYN_FLOOD',
        severity: m.globalRps > 150 ? 'Critical' : 'High',
        windowSuspicion: 0.94,
      };
    }
    if (m.udpTrafficRatio >= 0.55 && m.globalRps >= 50) {
      return {
        inferredPattern: 'DISTRIBUTED_UDP_FLOOD',
        severity: m.globalRps > 150 ? 'Critical' : 'High',
        windowSuspicion: 0.9,
      };
    }
    if (m.uniqueSourceIps >= 6 && m.maxPerIpRps >= 12 && m.failedConnectionRatio >= 0.2) {
      return {
        inferredPattern: 'MULTI_IP_FLOOD',
        severity: m.globalRps > 180 ? 'Critical' : 'High',
        windowSuspicion: 0.88,
      };
    }
    if (m.httpRequestFrequency >= 50 && (m.failedConnectionRatio >= 0.22 || m.behavioralSimilarity >= 0.62)) {
      return {
        inferredPattern: 'DISTRIBUTED_HTTP_FLOOD',
        severity: 'High',
        windowSuspicion: 0.86,
      };
    }
    if (m.failedConnectionRatio >= 0.28 || (m.behavioralSimilarity >= 0.68 && m.globalRps >= 55)) {
      return {
        inferredPattern: 'COORDINATED_MIXED_ATTACK',
        severity: 'High',
        windowSuspicion: 0.85,
      };
    }

    return {
      inferredPattern: m.globalRps >= 40 ? 'LEGITIMATE_FLASH_CROWD' : 'BENIGN_BASELINE',
      severity: 'Normal',
      windowSuspicion: 0.12,
    };
  }
}
