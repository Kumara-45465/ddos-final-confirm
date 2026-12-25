import {
  DistributedScenarioId,
  DistributedTrafficEvent,
} from './types.ts';

export interface ScenarioMetadata {
  id: DistributedScenarioId;
  code: 'A' | 'B' | 'C' | 'D' | 'E' | 'F';
  title: string;
  description: string;
  expectedGroundTruth: 0 | 1;
  typicalUniqueIps: string;
  challenge: string;
}

export const DISTRIBUTED_SCENARIOS: ScenarioMetadata[] = [
  {
    id: 'SCENARIO_A_SINGLE_IP_FLOOD',
    code: 'A',
    title: 'Single-IP High-Volume Flood',
    description: 'One source IP floods the target at high RPS with SYN/HTTP overload.',
    expectedGroundTruth: 1,
    typicalUniqueIps: '1–2 IPs',
    challenge: 'Baseline volumetric flood; easily caught by targeted per-IP controls.',
  },
  {
    id: 'SCENARIO_B_MULTI_IP_FLOOD',
    code: 'B',
    title: 'Multi-IP Simultaneous Flooding',
    description: '25 coordinated source IPs concurrently launch distributed SYN/UDP/HTTP bursts.',
    expectedGroundTruth: 1,
    typicalUniqueIps: '20–40 IPs',
    challenge: 'Requires multi-source coordination and progressive subnet/challenge response.',
  },
  {
    id: 'SCENARIO_C_IP_ROTATION',
    code: 'C',
    title: 'Continuous Source IP Rotation Attack',
    description: 'Attacker continuously rotates source IPs every 1–2 requests across TEST-NET ranges to evade per-IP blocks.',
    expectedGroundTruth: 1,
    typicalUniqueIps: '200–400 rotating IPs/win',
    challenge: 'Per-IP thresholds never trigger; requires global arrival velocity + behavioral correlation.',
  },
  {
    id: 'SCENARIO_D_LOW_RATE_1000_IPS',
    code: 'D',
    title: '1,000+ IP Low-Rate Distributed Swarm',
    description: 'Over 1,000 distinct bots each send only 1–2 moderate requests in a tight timing & packet-size pattern.',
    expectedGroundTruth: 1,
    typicalUniqueIps: '1,000+ IPs',
    challenge: 'Individual IPs stay strictly below rate limits; collective traffic floods the service.',
  },
  {
    id: 'SCENARIO_E_LEGITIMATE_SPIKE',
    code: 'E',
    title: 'Legitimate High-Demand Flash Crowd',
    description: 'High organic user volume with complete TCP handshakes, diverse packet sizes, and varied endpoints.',
    expectedGroundTruth: 0,
    typicalUniqueIps: '300–600 IPs',
    challenge: 'Must avoid false positives and preserve 100% legitimate traffic availability.',
  },
  {
    id: 'SCENARIO_F_MIXED_TRAFFIC',
    code: 'F',
    title: 'Mixed Adversarial + Legitimate Environment',
    description: 'Coordinated rotating/low-rate attack streams blended simultaneously with legitimate user sessions.',
    expectedGroundTruth: 1,
    typicalUniqueIps: '350+ mixed IPs',
    challenge: 'Must detect distributed attack while keeping legitimate traffic preservation high.',
  },
];

// Synthetic documentation/CGNAT RFC5737 & RFC6598 IP pools ONLY — never transmits on real network
function syntheticIp(poolSeed: number, idx: number): string {
  const prefixes = ['192.0.2', '198.51.100', '203.0.113', '100.64'];
  const p = prefixes[poolSeed % prefixes.length];
  if (p === '100.64') {
    const oct3 = Math.floor(idx / 250) % 250;
    const oct4 = (idx % 250) + 2;
    return `100.64.${oct3}.${oct4}`;
  }
  const oct4 = (idx % 250) + 2;
  return `${p}.${oct4}`;
}

export class DistributedAttackSimulator {
  private rotationEpoch = 1;

  public reset(): void {
    this.rotationEpoch = 1;
  }

  /**
   * Generates an isolated synthetic batch of flow events for a 5-second observation window.
   * Uses strictly non-routable documentation/test IP blocks (RFC5737 / RFC6598).
   */
  public generateScenarioWindow(
    scenarioId: DistributedScenarioId,
    baseTimestamp = Date.now(),
    intensityScale = 1.0
  ): { events: DistributedTrafficEvent[]; groundTruth: 0 | 1; windowDurationSec: number } {
    const windowDurationSec = 5.0;
    const events: DistributedTrafficEvent[] = [];
    this.rotationEpoch += 1;

    if (scenarioId === 'SCENARIO_A_SINGLE_IP_FLOOD') {
      const attackerIp = '198.51.100.240';
      const count = Math.round(450 * intensityScale);
      for (let i = 0; i < count; i++) {
        events.push({
          timestamp: baseTimestamp + Math.floor((i / count) * 4900),
          srcIp: attackerIp,
          dstIp: '10.0.1.10',
          dstPort: 80,
          protocol: 6,
          bytes: 64 + (i % 8),
          packets: 1,
          synFlag: true,
          ackFlag: false,
          rstFlag: i % 9 === 0,
          httpRequest: false,
          failedConn: true,
          userAgentHash: 'ua-syn-flood',
          endpoint: '/login',
          isAttackGroundTruth: 1,
          scenarioTag: scenarioId,
        });
      }
      // Small background of 10 normal user flows
      for (let i = 0; i < 12; i++) {
        events.push(this.makeNormalUserEvent(baseTimestamp + i * 380, `203.0.113.${10 + i}`, i, scenarioId));
      }
      return { events, groundTruth: 1, windowDurationSec };
    }

    if (scenarioId === 'SCENARIO_B_MULTI_IP_FLOOD') {
      const numAttackers = 26;
      const perIp = Math.round(24 * intensityScale);
      for (let a = 0; a < numAttackers; a++) {
        const ip = syntheticIp(a % 3, 20 + a * 3);
        for (let i = 0; i < perIp; i++) {
          const isUdp = a % 3 === 1;
          events.push({
            timestamp: baseTimestamp + Math.floor((i / perIp) * 4800) + (a % 15),
            srcIp: ip,
            dstIp: '10.0.1.10',
            dstPort: isUdp ? 53 : 80,
            protocol: isUdp ? 17 : 6,
            bytes: isUdp ? 512 : 128,
            packets: 1,
            synFlag: !isUdp,
            ackFlag: false,
            rstFlag: false,
            httpRequest: !isUdp && a % 3 === 2,
            failedConn: true,
            userAgentHash: 'ua-bot-multi',
            endpoint: '/api/search',
            isAttackGroundTruth: 1,
            scenarioTag: scenarioId,
          });
        }
      }
      return { events, groundTruth: 1, windowDurationSec };
    }

    if (scenarioId === 'SCENARIO_C_IP_ROTATION') {
      // Attacker rotates through hundreds of fresh ephemeral IPs (1-2 requests per IP!)
      const totalReqs = Math.round(520 * intensityScale);
      const offset = this.rotationEpoch * 300;
      for (let i = 0; i < totalReqs; i++) {
        const rotatingIp = syntheticIp(3, offset + i); // Fresh unique 100.64.x.y every request
        events.push({
          timestamp: baseTimestamp + Math.floor((i / totalReqs) * 4950),
          srcIp: rotatingIp,
          dstIp: '10.0.1.10',
          dstPort: 443,
          protocol: 6,
          bytes: 192, // tight packet size signature across rotated IPs
          packets: 1,
          synFlag: true,
          ackFlag: i % 5 === 0,
          rstFlag: i % 4 === 0,
          httpRequest: true,
          failedConn: i % 5 !== 0,
          userAgentHash: 'ua-rotator-sig-9',
          endpoint: '/api/v1/checkout',
          isAttackGroundTruth: 1,
          scenarioTag: scenarioId,
        });
      }
      return { events, groundTruth: 1, windowDurationSec };
    }

    if (scenarioId === 'SCENARIO_D_LOW_RATE_1000_IPS') {
      // 1,000+ distinct bots sending strictly 1 request every 5s (= 0.2 RPS per IP, completely below any per-IP limit!)
      const swarmSize = Math.round(1050 * intensityScale);
      for (let i = 0; i < swarmSize; i++) {
        const botIp = syntheticIp(3, 5000 + i);
        events.push({
          timestamp: baseTimestamp + Math.floor((i / swarmSize) * 4950),
          srcIp: botIp,
          dstIp: '10.0.1.10',
          dstPort: 80,
          protocol: 6,
          bytes: 256, // uniform bot request size
          packets: 1,
          synFlag: true,
          ackFlag: i % 3 === 0,
          rstFlag: i % 6 === 0,
          httpRequest: true,
          failedConn: i % 2 === 0,
          userAgentHash: 'ua-swarm-1k',
          endpoint: '/api/heavy-query',
          isAttackGroundTruth: 1,
          scenarioTag: scenarioId,
        });
      }
      return { events, groundTruth: 1, windowDurationSec };
    }

    if (scenarioId === 'SCENARIO_E_LEGITIMATE_SPIKE') {
      // High-demand legitimate flash crowd: diverse packet sizes, varied endpoints, completed handshakes, very few failures
      const users = Math.round(380 * intensityScale);
      const endpoints = ['/', '/products', '/images/banner.png', '/css/app.css', '/cart', '/profile', '/health'];
      const sizes = [140, 320, 640, 1180, 480, 910, 210, 1420];
      for (let i = 0; i < users; i++) {
        const ip = syntheticIp(i % 3, 10 + (i % 190));
        events.push({
          timestamp: baseTimestamp + Math.floor(Math.random() * 4900),
          srcIp: ip,
          dstIp: '10.0.1.10',
          dstPort: 443,
          protocol: 6,
          bytes: sizes[(i + this.rotationEpoch) % sizes.length] + (i % 75),
          packets: 2 + (i % 4),
          synFlag: i % 7 === 0,
          ackFlag: true,
          rstFlag: false,
          httpRequest: true,
          failedConn: i % 50 === 0, // < 2% natural retries
          userAgentHash: `ua-legit-${i % 18}`,
          endpoint: endpoints[i % endpoints.length],
          isAttackGroundTruth: 0,
          scenarioTag: scenarioId,
        });
      }
      return { events, groundTruth: 0, windowDurationSec };
    }

    // SCENARIO_F_MIXED_TRAFFIC: 45% legitimate users + 55% coordinated rotating/low-rate attack
    const legitCount = Math.round(180 * intensityScale);
    const attackCount = Math.round(320 * intensityScale);
    for (let i = 0; i < legitCount; i++) {
      events.push(this.makeNormalUserEvent(baseTimestamp + Math.floor(Math.random() * 4900), syntheticIp(0, 10 + (i % 90)), i, scenarioId));
    }
    const offset = this.rotationEpoch * 500;
    for (let i = 0; i < attackCount; i++) {
      const botIp = syntheticIp(3, offset + i);
      events.push({
        timestamp: baseTimestamp + Math.floor((i / attackCount) * 4950),
        srcIp: botIp,
        dstIp: '10.0.1.10',
        dstPort: 80,
        protocol: 6,
        bytes: 192,
        packets: 1,
        synFlag: true,
        ackFlag: false,
        rstFlag: i % 5 === 0,
        httpRequest: true,
        failedConn: true,
        userAgentHash: 'ua-mixed-bot',
        endpoint: '/api/v1/checkout',
        isAttackGroundTruth: 1,
        scenarioTag: scenarioId,
      });
    }
    events.sort((a, b) => a.timestamp - b.timestamp);
    return { events, groundTruth: 1, windowDurationSec };
  }

  private makeNormalUserEvent(
    timestamp: number,
    srcIp: string,
    seed: number,
    scenarioTag?: DistributedScenarioId
  ): DistributedTrafficEvent {
    const endpoints = ['/', '/home', '/catalog', '/assets/main.js', '/about'];
    const sizes = [180, 420, 780, 1280, 560];
    return {
      timestamp,
      srcIp,
      dstIp: '10.0.1.10',
      dstPort: 443,
      protocol: 6,
      bytes: sizes[seed % sizes.length] + (seed % 41),
      packets: 2 + (seed % 3),
      synFlag: seed % 6 === 0,
      ackFlag: true,
      rstFlag: false,
      httpRequest: true,
      failedConn: false,
      userAgentHash: `ua-legit-${seed % 14}`,
      endpoint: endpoints[seed % endpoints.length],
      isAttackGroundTruth: 0,
      scenarioTag,
    };
  }
}
