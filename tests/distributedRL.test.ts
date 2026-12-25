import fs from 'fs';
import path from 'path';
import {
  DistributedBehavioralCorrelator,
  DISTRIBUTED_STATE_FEATURE_NAMES,
} from '../src/ml/distributedCorrelator.ts';
import {
  DistributedDoubleDQNAgent,
  DistributedAdaptiveRewardEngine,
  DISTRIBUTED_ACTIONS,
} from '../src/ml/distributedRL.ts';
import { DistributedAttackSimulator, DISTRIBUTED_SCENARIOS } from '../src/ml/distributedSimulator.ts';
import { DistributedEvaluator, TraditionalThresholdDetector } from '../src/ml/distributedEvaluator.ts';
import { DataPreprocessor } from '../src/ml/preprocessor.ts';
import { RandomForestBaseline } from '../src/ml/randomForest.ts';
import { DQNAgent } from '../src/ml/dqnAgent.ts';
import { SQLiteService } from '../src/backend/db.ts';
import { GeoIpService } from '../src/backend/geoIpService.ts';
import { ThreatIntelService } from '../src/backend/threatIntelService.ts';
import { FirewallService } from '../src/backend/firewallService.ts';
import { DistributedScenarioId } from '../src/ml/types.ts';

async function runDistributedTests() {
  console.log('--- Starting Adaptive Distributed Double-DQN & Multi-IP Unit Tests ---');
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

  // 1. State representation & Scenario D (1,000-IP Low-Rate Swarm)
  assert(DISTRIBUTED_STATE_FEATURE_NAMES.length === 18, 'Distributed RL state uses 18 privacy-conscious features');
  assert(DISTRIBUTED_ACTIONS.length === 8, 'Progressive action space contains 8 distinct mitigation levels');

  const sim = new DistributedAttackSimulator();
  const correlator = new DistributedBehavioralCorrelator();
  const thresholdDet = new TraditionalThresholdDetector();

  const winD = sim.generateScenarioWindow('SCENARIO_D_LOW_RATE_1000_IPS', Date.now(), 1.0);
  const telD = correlator.analyzeWindow(winD.events, winD.windowDurationSec, true);

  assert(telD.normalizedState18.length === 18, 'Scenario D telemetry produces 18-dim normalized vector');
  assert(
    telD.normalizedState18.every((v) => Number.isFinite(v) && v >= 0 && v <= 1),
    'All 18 normalized features lie strictly within [0, 1]'
  );
  assert(
    telD.uniqueSourceIps >= 250 && telD.maxPerIpRps < 3.0,
    `Scenario D spreads swarm across many IPs (${telD.uniqueSourceIps} IPs, max per-IP ${telD.maxPerIpRps} req/s)`
  );
  assert(
    telD.inferredPattern === 'LOW_RATE_DISTRIBUTED_SWARM' ||
      telD.inferredPattern === 'DISTRIBUTED_HTTP_FLOOD' ||
      telD.inferredPattern === 'COORDINATED_MIXED_ATTACK',
    `Correlator identifies distributed low-rate swarm (got ${telD.inferredPattern})`
  );
  const tradD = thresholdDet.predictWindow(telD);
  assert(
    telD.maxPerIpRps < thresholdDet.perIpRpsThreshold,
    `Per-IP threshold (${thresholdDet.perIpRpsThreshold} rps) fails to trigger on low-rate swarm (max=${telD.maxPerIpRps}; tradDetected=${tradD.detected})`
  );

  // 2. Scenario C (Continuous IP Rotation)
  correlator.reset();
  const winC = sim.generateScenarioWindow('SCENARIO_C_IP_ROTATION', Date.now(), 1.0);
  const telC = correlator.analyzeWindow(winC.events, winC.windowDurationSec, true);
  assert(
    telC.ipRotationVelocity > 0.6 && telC.newIpArrivalRate > 5,
    `Scenario C captures rapid IP rotation (vel=${telC.ipRotationVelocity}, arrival=${telC.newIpArrivalRate}/s)`
  );

  // Adaptive Reward Engine penalizes repeating ineffective static per-IP blocks on rotation
  const rewardEng = new DistributedAdaptiveRewardEngine();
  rewardEng.evaluateActionOutcome(telC, 'TEMP_BLOCK_VERIFIED_SOURCE', 1);
  const repeatOut = rewardEng.evaluateActionOutcome(telC, 'TEMP_BLOCK_VERIFIED_SOURCE', 1);
  const goodOut = rewardEng.evaluateActionOutcome(telC, 'CHALLENGE_VERIFICATION', 1);
  assert(
    goodOut.rawReward > repeatOut.rawReward,
    `Reward function favors progressive challenge (${goodOut.rawReward}) over repeated per-IP blocks (${repeatOut.rawReward}) during IP rotation`
  );

  // 3. Scenario E (Legitimate Flash Crowd) & Shared-Subnet caution
  correlator.reset();
  const winE = sim.generateScenarioWindow('SCENARIO_E_LEGITIMATE_SPIKE', Date.now(), 1.0);
  const telE = correlator.analyzeWindow(winE.events, winE.windowDurationSec, true);
  assert(
    telE.inferredPattern === 'LEGITIMATE_FLASH_CROWD' || telE.inferredPattern === 'BENIGN_BASELINE',
    `Scenario E correctly preserves legitimate flash crowd identity (got ${telE.inferredPattern})`
  );
  const hasBenignMixedSubnet = telE.sharedSubnetsObserved.some((s) => s.benignMixed);
  assert(
    telE.sharedSubnetsObserved.length === 0 || hasBenignMixedSubnet || telE.clusters.length === 0,
    'Shared legitimate NAT/corporate subnets do not trigger malicious cluster false alarm'
  );

  // 4. Double-DQN PER Training + Stability + Checkpoint Save/Restore
  const agent = new DistributedDoubleDQNAgent();
  assert(agent.safeLearningMode === true, 'Safe learning mode defaults to true (zero OS blocking during training)');

  const scenarioCycle: DistributedScenarioId[] = [
    'SCENARIO_E_LEGITIMATE_SPIKE',
    'SCENARIO_A_SINGLE_IP_FLOOD',
    'SCENARIO_B_MULTI_IP_FLOOD',
    'SCENARIO_C_IP_ROTATION',
    'SCENARIO_D_LOW_RATE_1000_IPS',
    'SCENARIO_F_MIXED_TRAFFIC',
  ];

  const trainCorrelator = new DistributedBehavioralCorrelator();
  for (let ep = 1; ep <= 18; ep++) {
    trainCorrelator.reset();
    const initWin = sim.generateScenarioWindow(scenarioCycle[ep % scenarioCycle.length], Date.now(), 0.9);
    let curTel = trainCorrelator.analyzeWindow(initWin.events, initWin.windowDurationSec, true);
    let curTruth = initWin.groundTruth;
    for (let step = 0; step < 12; step++) {
      const sel = agent.selectAction(curTel.normalizedState18, false);
      const outcome = agent.rewardEngine.evaluateActionOutcome(curTel, sel.action, curTruth);
      const nextWin = sim.generateScenarioWindow(
        scenarioCycle[(ep + step + 1) % scenarioCycle.length],
        Date.now() + (step + 1) * 5000,
        0.95
      );
      const nextTel = trainCorrelator.analyzeWindow(nextWin.events, nextWin.windowDurationSec, true);
      agent.remember(curTel.normalizedState18, sel.actionIndex, outcome.normalizedReward, nextTel.normalizedState18, step === 11);
      agent.replay();
      curTel = nextTel;
      curTruth = nextWin.groundTruth;
    }
    agent.markEpisodeComplete();
  }

  const stability = agent.getStabilityMetrics();
  assert(agent.isTrained && stability.episodesCompleted === 18, `Double-DQN trained 18 episodes (stepCount=${stability.stepCount})`);
  assert(stability.replayBufferSize > 50, `Prioritized Experience Replay buffer populated (${stability.replayBufferSize} experiences)`);
  assert(
    Number.isFinite(stability.meanTdLoss) && stability.effectiveLearningRate <= agent.baseLearningRate,
    'Adaptive LR & finite TD loss stability verified'
  );

  const cp = agent.checkpoint();
  const restored = new DistributedDoubleDQNAgent();
  restored.loadCheckpoint(cp);
  const selOrig = agent.selectAction(telC.normalizedState18, true);
  const selRest = restored.selectAction(telC.normalizedState18, true);
  assert(
    selOrig.action === selRest.action && selOrig.confidence === selRest.confidence,
    `Checkpoint save & restore preserves identical inference policy (${selRest.action})`
  );

  // 5. 4-Way Benchmark Comparison
  const preproc = new DataPreprocessor();
  const dummyRf = new RandomForestBaseline(5, 3);
  const dummyDqn = new DQNAgent({ stateDim: 21, actionDim: 5 });
  const evaluator = new DistributedEvaluator();
  const bench = evaluator.runFourWayBenchmark({
    adaptiveAgent: agent,
    existingDqn: dummyDqn,
    randomForest: dummyRf,
    preprocessor: preproc,
    windowsPerScenario: 4,
  });

  assert(bench.length === 4, '4-way benchmark evaluates all 4 required detection approaches');
  const thresholdBench = bench.find((b) => b.approachId === 'THRESHOLD_BASELINE')!;
  const adaptiveBench = bench.find((b) => b.approachId === 'ADAPTIVE_DOUBLE_DQN')!;
  assert(
    adaptiveBench.f1Score >= thresholdBench.f1Score &&
      adaptiveBench.legitimateTrafficPreservation >= thresholdBench.legitimateTrafficPreservation,
    `Adaptive Double-DQN (F1=${(adaptiveBench.f1Score * 100).toFixed(1)}%, Legit=${(adaptiveBench.legitimateTrafficPreservation * 100).toFixed(1)}%) meets/beats static Thresholds (F1=${(thresholdBench.f1Score * 100).toFixed(1)}%, Legit=${(thresholdBench.legitimateTrafficPreservation * 100).toFixed(1)}%)`
  );
  assert(
    adaptiveBench.scenarioBreakdown.length === DISTRIBUTED_SCENARIOS.length,
    `Per-scenario breakdown covers all ${DISTRIBUTED_SCENARIOS.length} scenarios`
  );

  // 6. FirewallService progressive rules + SQLite DAO persistence
  const testDataDir = path.resolve(`./data_test_drl_${Date.now()}`);
  let openDb: SQLiteService | undefined;
  try {
    const db = new SQLiteService(testDataDir);
    openDb = db;
    await db.initialize();
    const geo = new GeoIpService(db);
    const intel = new ThreatIntelService(db, geo);
    const fw = new FirewallService(db, intel);
    assert(fw.executionMode === 'MONITOR', 'FirewallService defaults safely to MONITOR mode');
    fw.setMode('SIMULATION', true, false);

    const subRes = await fw.applyPreventionAction({
      ip: '198.51.100.0/24',
      action: 'SUBNET_RATE_LIMIT',
      reason: 'Distributed RL subnet shaping test',
      confidence: 0.91,
      rateLimitPps: 300,
      isManualAdminRequest: true,
    });
    assert(
      subRes.rule.status === 'ACTIVE' &&
        subRes.rule.rateLimitLimit === '300 pps' &&
        subRes.rule.verifiedOnOs === false,
      'SUBNET_RATE_LIMIT CIDR rule accepted cleanly in dry-run SIMULATION mode'
    );

    let cidrBlockRejected = false;
    try {
      await fw.applyPreventionAction({
        ip: '198.51.100.0/24',
        action: 'TEMPORARY_BLOCK',
        reason: 'Should reject CIDR on blocking rule',
        confidence: 0.9,
        isManualAdminRequest: true,
      });
    } catch {
      cidrBlockRejected = true;
    }
    assert(cidrBlockRejected, 'Blocking actions still strictly reject CIDR subnet ranges to prevent blast-radius bans');
  } finally {
    openDb?.close();
    fs.rmSync(testDataDir, { recursive: true, force: true });
  }

  console.log(`\nDistributed RL Tests Completed: ${passed} passed, ${failed} failed.`);
  if (failed > 0) process.exit(1);
}

runDistributedTests().catch((err) => {
  console.error('Distributed RL test suite crashed:', err);
  process.exit(1);
});
