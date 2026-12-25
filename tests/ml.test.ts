import fs from 'fs';
import path from 'path';
import { DataPreprocessor, FEATURE_NAMES_21 } from '../src/ml/preprocessor.ts';
import { RandomForestBaseline } from '../src/ml/randomForest.ts';
import { NeuralNetwork } from '../src/ml/neuralNet.ts';
import { DQNAgent } from '../src/ml/dqnAgent.ts';
import { RewardEngine } from '../src/ml/adaptiveReward.ts';
import { IpForensicsEngine } from '../src/ml/ipForensics.ts';

async function runUnitTests() {
  console.log('--- Starting 21-Feature TSD-DDoS 2026 / Orion 2026 Unit Tests ---');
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

  // Test 1: Real TSD-DDoS 2026 CSV ingestion + 21-feature mapping (no synthetic data)
  const preprocessor = new DataPreprocessor();
  const tsdTrainPath = path.resolve(
    process.cwd(),
    'public/assets/aistudio/DDoS-attack_Syn-Flood_-detection-train-set_9a1bb7ca.csv'
  );
  const tsdCsv = fs.readFileSync(tsdTrainPath, 'utf-8');
  const parsed = preprocessor.parseDatasetCSV(tsdCsv, 'DDoS-attack(Syn-Flood)-detection-train-set.csv', 'TSD-DDoS-2026');

  assert(parsed.records.length > 100, `Parsed real TSD-DDoS 2026 train records (${parsed.records.length} rows)`);
  assert(parsed.validation.granularity === 'TIME_WINDOW_5S', 'Detected 5-second non-overlapping window granularity');
  assert(parsed.validation.featureMapping.length === 21, 'Generated complete 21-feature provenance audit');

  // Test 2: Chronological Train/Val/Test Split (No temporal leakage)
  const subset = parsed.records.slice(0, 300);
  const split = preprocessor.splitChronologicalTrainValTest(subset, 0.6, 0.2);
  assert(split.train.length + split.val.length + split.test.length === subset.length, 'Chronological Train/Val/Test split preserves exact count');
  assert(split.train.length === 180 && split.val.length === 60 && split.test.length === 60, 'Chronological split matches 60/20/20 ratio');

  preprocessor.fit(split.train);
  const sampleFeats = preprocessor.transform(split.train[0]);
  assert(sampleFeats.length === 21 && FEATURE_NAMES_21.length === 21, `Feature vector has 21 dimensions (got ${sampleFeats.length})`);
  assert(sampleFeats.every((v) => v >= 0 && v <= 1), 'Normalized features lie strictly within [0, 1]');

  // Test 3: Class-balanced Random Forest + JSON Persistence
  const rf = new RandomForestBaseline(7, 4);
  const X_train = split.train.map((r) => preprocessor.transform(r));
  const y_train = split.train.map((r) => r.actualLabel);
  rf.train(X_train, y_train);
  assert(rf.isTrained, 'Random Forest trained successfully on TSD-DDoS 2026 features');

  const rfSerialized = rf.toJSON();
  const rfRestored = RandomForestBaseline.fromJSON(rfSerialized);
  const predA = rf.predict(sampleFeats);
  const predB = rfRestored.predict(sampleFeats);
  assert(predA.prediction === predB.prediction, 'Serialized/Restored Random Forest produces identical predictions');

  // Test 4: Neural Network & 5-Action Double-DQN Agent
  const net = new NeuralNetwork(21, 32, 16, 5);
  const fwd = net.forward(sampleFeats);
  assert(fwd.qValues.length === 5, 'DQN output Q-vector has 5 response actions');

  const loss = net.trainBatch([{ state: sampleFeats, action: 3, targetQ: 12.0 }], 0.01);
  assert(!Number.isNaN(loss) && Number.isFinite(loss), `Neural net backprop yields finite loss (${loss.toFixed(4)})`);

  const agent = new DQNAgent({ stateDim: 21, actionDim: 5, batchSize: 4, replayBufferSize: 50 });
  const actRes = agent.selectAction(sampleFeats, true);
  assert(actRes.action === 0 || actRes.action === 1, 'DQN binary attack decision mapped safely from 5 Q-actions');
  assert(
    ['MONITOR', 'ALERT', 'RATE_LIMIT', 'TEMPORARY_BLOCK', 'ESCALATE_FOR_APPROVAL'].includes(actRes.recommendedResponse),
    `Recommended RL defense action is valid (${actRes.recommendedResponse})`
  );

  for (let i = 0; i < 8; i++) {
    agent.remember(sampleFeats, 3, 10, sampleFeats, false);
  }
  const prevEps = agent.config.epsilon;
  agent.replay();
  assert(agent.getStepCount() === 1, 'DQN replay step increments cleanly');
  assert(agent.config.epsilon < prevEps, 'Epsilon decays after replay');

  // Test 5: Adaptive Reward Shaping Bounds
  const rewEng = new RewardEngine({ adaptiveEnabled: true, fnThreshold: 0.1 });
  assert(rewEng.evaluate(1, 1).reward === 10, 'TP reward matches +10');
  assert(rewEng.evaluate(0, 1).reward === -15, 'Initial FN penalty matches -15');
  for (let i = 0; i < 20; i++) rewEng.evaluate(0, 1);
  assert(rewEng.activePenaltyFN < -15 && rewEng.activePenaltyFN >= rewEng.config.minPenaltyFN, 'Adaptive FN penalty stays bounded');

  // Test 6: IP Forensics TLS Metadata Boundary & Unavailable IP Honesty
  const tlsFlow = {
    id: 'test_https_flow',
    timestamp: Date.now(),
    flowDuration: 5_000_000,
    totalFwdPackets: 1500,
    totalBwdPackets: 10,
    totalFwdBytes: 96000,
    totalBwdBytes: 640,
    packetsPerSec: 300,
    bytesPerSec: 19200,
    avgPacketSize: 64,
    protocol: 6,
    tcpFlags: { syn: 1200, synAck: 4, ack: 4, fin: 0, rst: 2, psh: 0, urg: 0 },
    actualLabel: 1 as 0 | 1,
    dstPort: 443,
  };
  const forensic = IpForensicsEngine.analyzeFlow(tlsFlow);
  assert(forensic.httpsMetadataOnly === true, 'Port 443 classified strictly as HTTPS metadata anomaly without claiming decryption');
  assert(forensic.srcIp.startsWith('Unavailable'), 'Missing IP in window dataset reports Unavailable instead of fabricating a random IP');

  console.log(`--- Unit Tests Finished: ${passed} Passed, ${failed} Failed ---`);
  if (failed > 0) process.exit(1);
}

runUnitTests();
