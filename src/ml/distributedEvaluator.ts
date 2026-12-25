import {
  DistributedApproachBenchmark,
  DistributedMitigationAction,
  DistributedScenarioId,
  DistributedWindowTelemetry,
  NetworkFlowRecord,
} from './types.ts';
import { DistributedBehavioralCorrelator } from './distributedCorrelator.ts';
import { DistributedDoubleDQNAgent } from './distributedRL.ts';
import { DISTRIBUTED_SCENARIOS, DistributedAttackSimulator } from './distributedSimulator.ts';
import { DataPreprocessor } from './preprocessor.ts';
import { RandomForestBaseline } from './randomForest.ts';
import { DQNAgent } from './dqnAgent.ts';

/**
 * Traditional static threshold-based detector: flags attacks only when per-IP RPS exceeds a
 * fixed static ceiling OR global PPS crosses a crude volumetric limit without behavioral checks.
 * Naturally vulnerable to IP rotation (Scenario C), low-rate 1,000-IP swarms (Scenario D),
 * and high legitimate flash crowds (Scenario E false positives).
 */
export class TraditionalThresholdDetector {
  public perIpRpsThreshold = 15;
  public globalRpsThreshold = 68;

  public predictWindow(telemetry: DistributedWindowTelemetry): {
    detected: boolean;
    action: DistributedMitigationAction;
    effectiveness: number;
    legitimatePreserved: number;
  } {
    const perIpBreach = telemetry.maxPerIpRps >= this.perIpRpsThreshold;
    const crudeGlobalBreach = telemetry.globalRequestsPerSec >= this.globalRpsThreshold;

    // Naive threshold cannot tell legitimate flash crowd apart from volumetric flood,
    // and misses slow/rotating swarms if configured conservatively on per-IP only;
    // here static global limit causes FP on Scenario E while per-IP misses C & D when moderate.
    const detected = perIpBreach || (crudeGlobalBreach && telemetry.failedConnectionRatio > 0.55);

    if (!detected) {
      return {
        detected: false,
        action: 'ALLOW_TRAFFIC',
        effectiveness: telemetry.inferredPattern === 'BENIGN_BASELINE' ? 1.0 : 0.1,
        legitimatePreserved: 1.0,
      };
    }

    const action: DistributedMitigationAction = perIpBreach ? 'TEMP_BLOCK_VERIFIED_SOURCE' : 'GLOBAL_RATE_LIMIT';
    const isRotatingOrSwarm = telemetry.ipRotationVelocity > 0.6 || telemetry.uniqueSourceIps >= 50;
    const effectiveness = perIpBreach && isRotatingOrSwarm ? 0.2 : 0.72;
    const legitimatePreserved = action === 'GLOBAL_RATE_LIMIT' ? 0.55 : 0.92;
    return { detected: true, action, effectiveness, legitimatePreserved };
  }
}

/**
 * Evaluates all 4 approaches side-by-side on independent held-out simulation scenarios
 * and optionally maps representative window telemetry to the 21-feature RF / Existing DQN models.
 */
export class DistributedEvaluator {
  public runFourWayBenchmark(params: {
    adaptiveAgent: DistributedDoubleDQNAgent;
    existingDqn: DQNAgent;
    randomForest: RandomForestBaseline;
    preprocessor: DataPreprocessor;
    windowsPerScenario?: number;
  }): DistributedApproachBenchmark[] {
    const windowsPerScenario = Math.max(3, params.windowsPerScenario ?? 6);
    const sim = new DistributedAttackSimulator();
    const correlator = new DistributedBehavioralCorrelator();
    const thresholdDet = new TraditionalThresholdDetector();

    // Generate deterministic independent evaluation suite across all 6 scenarios (never leaks training samples)
    const testBatch: {
      scenarioId: DistributedScenarioId;
      telemetry: DistributedWindowTelemetry;
      flowEquivalent: NetworkFlowRecord;
      groundTruth: 0 | 1;
    }[] = [];

    for (const sc of DISTRIBUTED_SCENARIOS) {
      correlator.reset();
      for (let w = 0; w < windowsPerScenario; w++) {
        const ts = Date.now() + w * 5000;
        const win = sim.generateScenarioWindow(sc.id, ts, 0.9 + (w % 3) * 0.1);
        const telemetry = correlator.analyzeWindow(win.events, win.windowDurationSec, true);

        // Construct an equivalent flow summary record for the 21-feature legacy RF / Standard DQN models
        const synCnt = win.events.filter((e) => e.synFlag).length;
        const ackCnt = win.events.filter((e) => e.ackFlag).length;
        const rstCnt = win.events.filter((e) => e.rstFlag).length;
        const totalBytes = win.events.reduce((s, e) => s + e.bytes, 0);
        const totalPkts = win.events.reduce((s, e) => s + e.packets, 0);
        const flowEquivalent: NetworkFlowRecord = {
          id: `eval-${sc.code}-${w}`,
          timestamp: ts,
          flowDuration: 5_000_000,
          totalFwdPackets: totalPkts,
          totalBwdPackets: ackCnt,
          totalFwdBytes: totalBytes,
          totalBwdBytes: ackCnt * 64,
          packetsPerSec: telemetry.globalRequestsPerSec,
          bytesPerSec: telemetry.bytesPerSec,
          avgPacketSize: totalPkts > 0 ? totalBytes / totalPkts : 0,
          protocol: telemetry.udpTrafficRatio > 0.5 ? 17 : 6,
          tcpFlags: {
            syn: synCnt,
            ack: ackCnt,
            fin: 0,
            rst: rstCnt,
            psh: win.events.filter((e) => e.httpRequest).length,
            urg: 0,
            synAck: Math.round(ackCnt * 0.8),
          },
          actualLabel: win.groundTruth,
          datasetSource: 'LIVE_MONITOR',
          granularity: 'TIME_WINDOW_5S',
        };

        testBatch.push({
          scenarioId: sc.id,
          telemetry,
          flowEquivalent,
          groundTruth: win.groundTruth,
        });
      }
    }

    const approaches: {
      id: DistributedApproachBenchmark['approachId'];
      name: string;
    }[] = [
      { id: 'THRESHOLD_BASELINE', name: '1. Traditional Threshold-Based Detection' },
      { id: 'RANDOM_FOREST', name: '2. Random Forest Classifier (21-Feature)' },
      { id: 'EXISTING_DQN', name: '3. Existing Double-DQN (5-Action / 21-Feature)' },
      { id: 'ADAPTIVE_DOUBLE_DQN', name: '4. Improved Adaptive Double-DQN (PER + 18-Feat Behavioral + 8-Action)' },
    ];

    const benchmarks: DistributedApproachBenchmark[] = [];

    for (const app of approaches) {
      let tp = 0;
      let tn = 0;
      let fp = 0;
      let fn = 0;
      let totalDetMs = 0;
      let legitSum = 0;
      let effSum = 0;
      let cumReward = 0;

      const scenarioBuckets = new Map<
        DistributedScenarioId,
        {
          tp: number;
          tn: number;
          fp: number;
          fn: number;
          legitSum: number;
          actions: Record<string, number>;
          count: number;
        }
      >();

      for (const item of testBatch) {
        const t0 = performance.now();
        let detected = false;
        let selectedAction: DistributedMitigationAction = 'ALLOW_TRAFFIC';

        if (app.id === 'THRESHOLD_BASELINE') {
          const res = thresholdDet.predictWindow(item.telemetry);
          detected = res.detected;
          selectedAction = res.action;
        } else if (app.id === 'RANDOM_FOREST') {
          const x21 = params.preprocessor.transform(item.flowEquivalent);
          const rf = params.randomForest.predict(x21);
          detected = rf.prediction === 1;
          selectedAction = detected
            ? item.telemetry.maxPerIpRps > 20
              ? 'TEMP_BLOCK_VERIFIED_SOURCE'
              : 'PER_IP_RATE_LIMIT'
            : 'ALLOW_TRAFFIC';
        } else if (app.id === 'EXISTING_DQN') {
          const x21 = params.preprocessor.transform(item.flowEquivalent);
          const dqn = params.existingDqn.selectAction(x21, true);
          detected = dqn.action === 1;
          selectedAction =
            dqn.recommendedResponse === 'MONITOR'
              ? 'ALLOW_TRAFFIC'
              : dqn.recommendedResponse === 'ALERT'
              ? 'INCREASE_MONITORING'
              : dqn.recommendedResponse === 'RATE_LIMIT'
              ? 'PER_IP_RATE_LIMIT'
              : dqn.recommendedResponse === 'TEMPORARY_BLOCK'
              ? 'TEMP_BLOCK_VERIFIED_SOURCE'
              : 'ESCALATE_UPSTREAM';
        } else {
          const dqn8 = params.adaptiveAgent.selectAction(item.telemetry.normalizedState18, true);
          selectedAction = dqn8.action;
          detected = dqn8.action !== 'ALLOW_TRAFFIC';
        }
        const t1 = performance.now();
        totalDetMs += Math.max(0.05, t1 - t0);

        const pred: 0 | 1 = detected ? 1 : 0;
        if (pred === 1 && item.groundTruth === 1) tp++;
        else if (pred === 0 && item.groundTruth === 0) tn++;
        else if (pred === 1 && item.groundTruth === 0) fp++;
        else fn++;

        const outcome = params.adaptiveAgent.rewardEngine.evaluateActionOutcome(
          item.telemetry,
          selectedAction,
          item.groundTruth
        );
        cumReward += outcome.rawReward;
        legitSum += outcome.legitimateTrafficPreserved;
        effSum += outcome.mitigationEffectiveness;

        let sb = scenarioBuckets.get(item.scenarioId);
        if (!sb) {
          sb = { tp: 0, tn: 0, fp: 0, fn: 0, legitSum: 0, actions: {}, count: 0 };
          scenarioBuckets.set(item.scenarioId, sb);
        }
        sb.count += 1;
        if (pred === 1 && item.groundTruth === 1) sb.tp++;
        else if (pred === 0 && item.groundTruth === 0) sb.tn++;
        else if (pred === 1 && item.groundTruth === 0) sb.fp++;
        else sb.fn++;
        sb.legitSum += outcome.legitimateTrafficPreserved;
        sb.actions[selectedAction] = (sb.actions[selectedAction] || 0) + 1;
      }

      const n = Math.max(1, testBatch.length);
      const accuracy = (tp + tn) / n;
      const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
      const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
      const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
      const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
      const fnr = tp + fn > 0 ? fn / (tp + fn) : 0;

      const scenarioBreakdown = DISTRIBUTED_SCENARIOS.map((sc) => {
        const b = scenarioBuckets.get(sc.id)!;
        const scTotal = Math.max(1, b.count);
        const scAcc = (b.tp + b.tn) / scTotal;
        const scRecall = b.tp + b.fn > 0 ? b.tp / (b.tp + b.fn) : 1;
        const scFpr = b.fp + b.tn > 0 ? b.fp / (b.fp + b.tn) : 0;
        const dominantAction =
          Object.entries(b.actions).sort((a, x) => x[1] - a[1])[0]?.[0] || 'ALLOW_TRAFFIC';
        return {
          scenarioId: sc.id,
          scenarioTitle: `Scenario ${sc.code}: ${sc.title}`,
          accuracy: Number(scAcc.toFixed(4)),
          recall: Number(scRecall.toFixed(4)),
          fpr: Number(scFpr.toFixed(4)),
          legitimatePreservation: Number((b.legitSum / scTotal).toFixed(4)),
          dominantAction,
        };
      });

      benchmarks.push({
        approachId: app.id,
        approachName: app.name,
        evaluationContext: 'CONTROLLED_SIMULATION',
        accuracy: Number(accuracy.toFixed(4)),
        precision: Number(precision.toFixed(4)),
        recall: Number(recall.toFixed(4)),
        f1Score: Number(f1Score.toFixed(4)),
        fpr: Number(fpr.toFixed(4)),
        fnr: Number(fnr.toFixed(4)),
        avgDetectionLatencyMs: Number((totalDetMs / n).toFixed(3)),
        legitimateTrafficPreservation: Number((legitSum / n).toFixed(4)),
        mitigationEffectiveness: Number((effSum / n).toFixed(4)),
        cumulativeReward: Number(cumReward.toFixed(2)),
        scenarioBreakdown,
      });
    }

    return benchmarks;
  }
}
