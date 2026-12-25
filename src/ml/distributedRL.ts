import {
  DistributedAttackPattern,
  DistributedMitigationAction,
  DistributedRewardWeights,
  DistributedStabilityMetrics,
  DistributedWindowTelemetry,
} from './types.ts';
import { NeuralNetwork } from './neuralNet.ts';
import { DISTRIBUTED_STATE_DIM } from './distributedCorrelator.ts';

export const DISTRIBUTED_ACTIONS: DistributedMitigationAction[] = [
  'ALLOW_TRAFFIC',
  'INCREASE_MONITORING',
  'PER_IP_RATE_LIMIT',
  'SUBNET_RATE_LIMIT',
  'GLOBAL_RATE_LIMIT',
  'TEMP_BLOCK_VERIFIED_SOURCE',
  'CHALLENGE_VERIFICATION',
  'ESCALATE_UPSTREAM',
];

export interface PrioritizedExp {
  state: number[];
  actionIndex: number;
  reward: number; // Normalized reward for stable Q-updates
  nextState: number[];
  done: boolean;
  priority: number;
}

/**
 * Consequence-aware, weight-configurable reward engine for progressive 8-action mitigation
 * with Welford online reward normalization.
 */
export class DistributedAdaptiveRewardEngine {
  public weights: DistributedRewardWeights;
  private rewardCount = 0;
  private rewardMean = 0;
  private rewardM2 = 1;
  private lastSelectedAction: DistributedMitigationAction | null = null;
  private repeatIneffectiveStreak = 0;

  constructor(custom?: Partial<DistributedRewardWeights>) {
    this.weights = {
      attackDetectionWeight: 12.0,
      mitigationEffectivenessWeight: 10.0,
      legitimatePreservationWeight: 8.0,
      fpPenaltyWeight: 14.0,
      fnPenaltyWeight: 18.0,
      overMitigationPenaltyWeight: 9.0,
      ineffectiveRepeatPenaltyWeight: 6.0,
      rewardNormalizationEnabled: true,
      ...custom,
    };
  }

  public reset(custom?: Partial<DistributedRewardWeights>): void {
    if (custom) {
      this.weights = { ...this.weights, ...custom };
    }
    this.rewardCount = 0;
    this.rewardMean = 0;
    this.rewardM2 = 1;
    this.lastSelectedAction = null;
    this.repeatIneffectiveStreak = 0;
  }

  public getStats(): { mean: number; std: number } {
    const std = this.rewardCount > 1 ? Math.sqrt(this.rewardM2 / (this.rewardCount - 1)) : 1;
    return { mean: this.rewardMean, std: Math.max(0.5, std) };
  }

  private normalizeReward(raw: number): number {
    this.rewardCount += 1;
    const delta = raw - this.rewardMean;
    this.rewardMean += delta / this.rewardCount;
    const delta2 = raw - this.rewardMean;
    this.rewardM2 += delta * delta2;
    if (!this.weights.rewardNormalizationEnabled || this.rewardCount < 5) {
      return Math.max(-5, Math.min(5, raw / 10));
    }
    const std = Math.max(1.0, Math.sqrt(this.rewardM2 / (this.rewardCount - 1)));
    return Math.max(-5, Math.min(5, (raw - this.rewardMean) / std));
  }

  /**
   * Computes mitigation effectiveness (0..1) and legitimate traffic preservation (0..1)
   * given the observed traffic topology and selected RL action.
   */
  public evaluateActionOutcome(
    telemetry: DistributedWindowTelemetry,
    action: DistributedMitigationAction,
    groundTruthAttack: 0 | 1
  ): {
    rawReward: number;
    normalizedReward: number;
    mitigationEffectiveness: number;
    legitimateTrafficPreserved: number;
    detectedAttack: boolean;
    explanation: string[];
  } {
    const detectedAttack = action !== 'ALLOW_TRAFFIC';
    const pattern = telemetry.inferredPattern;
    const explanation: string[] = [];
    let mitigationEffectiveness = 0.0;
    let legitimatePreserved = 1.0;
    let rawReward = 0;

    if (groundTruthAttack === 0) {
      // Benign / Legitimate traffic flash crowd (Scenario E)
      if (action === 'ALLOW_TRAFFIC') {
        mitigationEffectiveness = 1.0;
        legitimatePreserved = 1.0;
        rawReward += this.weights.legitimatePreservationWeight * 1.25;
        explanation.push('Legitimate traffic allowed cleanly (100% availability preserved).');
      } else if (action === 'INCREASE_MONITORING') {
        mitigationEffectiveness = 0.95;
        legitimatePreserved = 0.99;
        rawReward += this.weights.legitimatePreservationWeight * 0.9;
        explanation.push('Observed benign surge with passive telemetry increase and zero user disruption.');
      } else if (action === 'CHALLENGE_VERIFICATION') {
        mitigationEffectiveness = 0.55;
        legitimatePreserved = 0.85;
        rawReward -= this.weights.overMitigationPenaltyWeight * 0.6;
        explanation.push('Unnecessary challenge verification slightly degraded benign user UX.');
      } else if (action === 'PER_IP_RATE_LIMIT' || action === 'SUBNET_RATE_LIMIT') {
        mitigationEffectiveness = 0.25;
        legitimatePreserved = 0.62;
        rawReward -= this.weights.fpPenaltyWeight + this.weights.overMitigationPenaltyWeight * 0.5;
        explanation.push('False positive rate-limit impacted legitimate traffic availability.');
      } else {
        // GLOBAL_RATE_LIMIT, TEMP_BLOCK_VERIFIED_SOURCE, ESCALATE_UPSTREAM on benign traffic
        mitigationEffectiveness = 0.05;
        legitimatePreserved = 0.35;
        rawReward -= this.weights.fpPenaltyWeight * 1.4 + this.weights.overMitigationPenaltyWeight;
        explanation.push('Severe over-mitigation blocked or throttled legitimate traffic spike.');
      }
    } else {
      // Actual DDoS Attack (Scenarios A, B, C, D, F)
      if (action === 'ALLOW_TRAFFIC') {
        mitigationEffectiveness = 0.0;
        legitimatePreserved = 0.4; // Service overloaded by flood
        rawReward -= this.weights.fnPenaltyWeight;
        explanation.push('Missed DDoS attack (False Negative): malicious flood permitted unchecked.');
      } else if (action === 'INCREASE_MONITORING') {
        mitigationEffectiveness = 0.2;
        legitimatePreserved = 0.5;
        rawReward += this.weights.attackDetectionWeight * 0.3 - this.weights.fnPenaltyWeight * 0.65;
        explanation.push('Attack flagged for monitoring only; active flood remained unmitigated.');
      } else {
        const eff = this.scoreMitigationFit(pattern, telemetry, action);
        mitigationEffectiveness = eff.effectiveness;
        legitimatePreserved = eff.legitimatePreserved;
        rawReward +=
          this.weights.attackDetectionWeight +
          this.weights.mitigationEffectivenessWeight * mitigationEffectiveness +
          this.weights.legitimatePreservationWeight * legitimatePreserved;

        if (eff.overAggressivePenalty > 0) {
          rawReward -= this.weights.overMitigationPenaltyWeight * eff.overAggressivePenalty;
        }
        if (eff.ineffectiveForRotation) {
          if (this.lastSelectedAction === action) {
            this.repeatIneffectiveStreak += 1;
          } else {
            this.repeatIneffectiveStreak = 1;
          }
          rawReward -= this.weights.ineffectiveRepeatPenaltyWeight * Math.min(2.5, this.repeatIneffectiveStreak * 0.8);
          explanation.push('Per-IP-only control is ineffective against rotating/1000-IP distributed traffic.');
        } else {
          this.repeatIneffectiveStreak = 0;
          explanation.push(eff.note);
        }
      }
    }

    this.lastSelectedAction = action;
    const normalizedReward = this.normalizeReward(rawReward);

    return {
      rawReward: Number(rawReward.toFixed(3)),
      normalizedReward: Number(normalizedReward.toFixed(3)),
      mitigationEffectiveness: Number(mitigationEffectiveness.toFixed(3)),
      legitimateTrafficPreserved: Number(legitimatePreserved.toFixed(3)),
      detectedAttack,
      explanation,
    };
  }

  private scoreMitigationFit(
    pattern: DistributedAttackPattern,
    telemetry: DistributedWindowTelemetry,
    action: DistributedMitigationAction
  ): {
    effectiveness: number;
    legitimatePreserved: number;
    overAggressivePenalty: number;
    ineffectiveForRotation: boolean;
    note: string;
  } {
    // Scenario A: Single-IP high volume flood
    if (pattern === 'SINGLE_IP_FLOOD' || telemetry.uniqueSourceIps <= 3) {
      if (action === 'TEMP_BLOCK_VERIFIED_SOURCE' || action === 'PER_IP_RATE_LIMIT') {
        return {
          effectiveness: 0.97,
          legitimatePreserved: 0.99,
          overAggressivePenalty: 0,
          ineffectiveForRotation: false,
          note: `Targeted ${action} neutralized single-source flood with near-zero impact on other users.`,
        };
      }
      if (action === 'GLOBAL_RATE_LIMIT' || action === 'ESCALATE_UPSTREAM') {
        return {
          effectiveness: 0.72,
          legitimatePreserved: 0.65,
          overAggressivePenalty: 0.6,
          ineffectiveForRotation: false,
          note: `${action} slowed single-IP flood but was broader than necessary.`,
        };
      }
      return {
        effectiveness: 0.68,
        legitimatePreserved: 0.9,
        overAggressivePenalty: 0.1,
        ineffectiveForRotation: false,
        note: `Partial containment using ${action}.`,
      };
    }

    // Scenario C: Rapid IP Rotation Attack -> per-IP blocking is bypassed; Challenge / Global / Escalate win!
    if (pattern === 'IP_ROTATION_ATTACK' || telemetry.ipRotationVelocity >= 0.65) {
      if (action === 'CHALLENGE_VERIFICATION' || action === 'GLOBAL_RATE_LIMIT') {
        return {
          effectiveness: 0.94,
          legitimatePreserved: 0.91,
          overAggressivePenalty: 0,
          ineffectiveForRotation: false,
          note: `${action} defeated IP rotation by enforcing behavioral/global controls independent of IP churn.`,
        };
      }
      if (action === 'ESCALATE_UPSTREAM') {
        return {
          effectiveness: 0.91,
          legitimatePreserved: 0.87,
          overAggressivePenalty: 0.05,
          ineffectiveForRotation: false,
          note: 'Upstream escalation scrubbed distributed rotating IP flood effectively.',
        };
      }
      if (action === 'SUBNET_RATE_LIMIT') {
        return {
          effectiveness: 0.72,
          legitimatePreserved: 0.78,
          overAggressivePenalty: 0.15,
          ineffectiveForRotation: false,
          note: 'Subnet-level rate limit absorbed part of rotating pool.',
        };
      }
      // PER_IP_RATE_LIMIT or TEMP_BLOCK_VERIFIED_SOURCE fail against continuous IP rotation
      return {
        effectiveness: 0.22,
        legitimatePreserved: 0.6,
        overAggressivePenalty: 0.3,
        ineffectiveForRotation: true,
        note: 'Static per-IP rule bypassed by rapid source IP rotation.',
      };
    }

    // Scenario D: 1,000+ low-rate distributed swarm
    if (pattern === 'LOW_RATE_DISTRIBUTED_SWARM' || (telemetry.uniqueSourceIps >= 50 && telemetry.meanPerIpRps < 5)) {
      if (action === 'CHALLENGE_VERIFICATION' || action === 'GLOBAL_RATE_LIMIT' || action === 'ESCALATE_UPSTREAM') {
        return {
          effectiveness: 0.93,
          legitimatePreserved: 0.9,
          overAggressivePenalty: 0,
          ineffectiveForRotation: false,
          note: `${action} countered coordinated low-rate swarm without relying on per-IP thresholds.`,
        };
      }
      if (action === 'SUBNET_RATE_LIMIT') {
        return {
          effectiveness: 0.78,
          legitimatePreserved: 0.8,
          overAggressivePenalty: 0.1,
          ineffectiveForRotation: false,
          note: 'Subnet rate limit dampened coordinated prefixes while protecting clean subnets.',
        };
      }
      return {
        effectiveness: 0.25,
        legitimatePreserved: 0.65,
        overAggressivePenalty: 0.25,
        ineffectiveForRotation: true,
        note: 'Per-IP threshold action missed low-rate swarm below per-host limits.',
      };
    }

    // Scenario B / Distributed SYN / UDP / HTTP / Mixed Attacks
    if (action === 'SUBNET_RATE_LIMIT' || action === 'CHALLENGE_VERIFICATION' || action === 'GLOBAL_RATE_LIMIT') {
      return {
        effectiveness: 0.9,
        legitimatePreserved: 0.89,
        overAggressivePenalty: 0,
        ineffectiveForRotation: false,
        note: `${action} progressively mitigated multi-IP distributed flood.`,
      };
    }
    if (action === 'TEMP_BLOCK_VERIFIED_SOURCE' || action === 'PER_IP_RATE_LIMIT') {
      return {
        effectiveness: 0.78,
        legitimatePreserved: 0.92,
        overAggressivePenalty: 0,
        ineffectiveForRotation: false,
        note: `${action} mitigated high-rate attackers in multi-IP flood.`,
      };
    }
    return {
      effectiveness: 0.86,
      legitimatePreserved: 0.84,
      overAggressivePenalty: 0.1,
      ineffectiveForRotation: false,
      note: 'Escalated multi-vector distributed flood upstream.',
    };
  }
}

/**
 * Upgraded Double-DQN Agent with Prioritized Experience Replay (PER),
 * Target Network sync, Adaptive Learning Rate, Safe Learning Boundaries, and 8 Progressive Actions.
 */
export class DistributedDoubleDQNAgent {
  public stateDim = DISTRIBUTED_STATE_DIM;
  public actionDim = DISTRIBUTED_ACTIONS.length; // 8 actions
  public policyNet: NeuralNetwork;
  public targetNet: NeuralNetwork;
  public rewardEngine = new DistributedAdaptiveRewardEngine();

  public baseLearningRate = 0.0025;
  public lrDecay = 0.0005;
  public gamma = 0.94;
  public epsilon = 1.0;
  public epsilonMin = 0.05;
  public epsilonDecay = 0.992;
  public replayBufferSize = 6000;
  public batchSize = 32;
  public targetUpdateFreq = 25;
  public perAlpha = 0.65;
  public perBeta = 0.4;
  public safeLearningMode = true; // Never runs real OS firewall changes during RL training

  private replayBuffer: PrioritizedExp[] = [];
  private bufferIdx = 0;
  private maxPriority = 1.0;
  private stepCount = 0;
  private episodesCompleted = 0;
  private meanTdLoss = 0;
  private meanQValue = 0;
  private lastActionIndex = -1;
  private actionSwitchCount = 0;
  public isTrained = false;
  public versionTag = 'v2.0-untrained';

  constructor() {
    this.policyNet = new NeuralNetwork(this.stateDim, 64, 32, this.actionDim);
    this.targetNet = this.policyNet.clone();
  }

  public reset(keepWeights = false): void {
    if (!keepWeights) {
      this.policyNet = new NeuralNetwork(this.stateDim, 64, 32, this.actionDim);
      this.targetNet = this.policyNet.clone();
      this.isTrained = false;
      this.versionTag = 'v2.0-untrained';
    }
    this.replayBuffer = [];
    this.bufferIdx = 0;
    this.maxPriority = 1.0;
    this.stepCount = 0;
    this.episodesCompleted = 0;
    this.meanTdLoss = 0;
    this.meanQValue = 0;
    this.epsilon = 1.0;
    this.perBeta = 0.4;
    this.actionSwitchCount = 0;
    this.lastActionIndex = -1;
    this.rewardEngine.reset();
  }

  public getEffectiveLearningRate(): number {
    return Math.max(0.0002, this.baseLearningRate / (1 + this.lrDecay * this.stepCount));
  }

  public selectAction(
    state18: number[],
    forceGreedy = false
  ): {
    actionIndex: number;
    action: DistributedMitigationAction;
    qValues: number[];
    confidence: number;
    isExploration: boolean;
  } {
    const safeState =
      state18.length === this.stateDim
        ? state18
        : state18.length > this.stateDim
        ? state18.slice(0, this.stateDim)
        : [...state18, ...new Array(this.stateDim - state18.length).fill(0)];

    const qValues = this.policyNet.predict(safeState);
    this.meanQValue = qValues.reduce((a, b) => a + b, 0) / qValues.length;

    let chosenIdx = 0;
    let isExploration = false;

    if (!forceGreedy && Math.random() < this.epsilon) {
      chosenIdx = Math.floor(Math.random() * this.actionDim);
      isExploration = true;
    } else {
      let bestQ = qValues[0];
      for (let i = 1; i < qValues.length; i++) {
        if (qValues[i] > bestQ) {
          bestQ = qValues[i];
          chosenIdx = i;
        }
      }
    }

    if (this.lastActionIndex !== -1 && this.lastActionIndex !== chosenIdx) {
      this.actionSwitchCount += 1;
    }
    this.lastActionIndex = chosenIdx;

    // Softmax probability confidence
    const temp = 1.5;
    const maxL = Math.max(...qValues.map((q) => Math.min(20, Math.max(-20, q / temp))));
    const exps = qValues.map((q) => Math.exp(Math.min(20, Math.max(-20, q / temp)) - maxL));
    const sumExp = exps.reduce((a, b) => a + b, 0) || 1;
    const confidence = Math.max(0.5, Math.min(0.99, exps[chosenIdx] / sumExp));

    return {
      actionIndex: chosenIdx,
      action: DISTRIBUTED_ACTIONS[chosenIdx],
      qValues,
      confidence,
      isExploration,
    };
  }

  public remember(
    state: number[],
    actionIndex: number,
    normalizedReward: number,
    nextState: number[],
    done: boolean
  ): void {
    const exp: PrioritizedExp = {
      state: [...state],
      actionIndex: Math.max(0, Math.min(this.actionDim - 1, actionIndex)),
      reward: normalizedReward,
      nextState: [...nextState],
      done,
      priority: this.maxPriority,
    };

    if (this.replayBuffer.length < this.replayBufferSize) {
      this.replayBuffer.push(exp);
    } else {
      this.replayBuffer[this.bufferIdx] = exp;
      this.bufferIdx = (this.bufferIdx + 1) % this.replayBufferSize;
    }
  }

  public replay(): number {
    if (this.replayBuffer.length < this.batchSize) return 0;
    const bufLen = this.replayBuffer.length;
    const weights = this.replayBuffer.map((e) => Math.pow(Math.max(1e-4, e.priority), this.perAlpha));
    const totalW = weights.reduce((a, b) => a + b, 0) || 1;

    const batch: { state: number[]; action: number; targetQ: number }[] = [];
    for (let i = 0; i < this.batchSize; i++) {
      let pick = Math.random() * totalW;
      let idx = 0;
      for (let j = 0; j < bufLen; j++) {
        pick -= weights[j];
        if (pick <= 0) {
          idx = j;
          break;
        }
      }
      const { state, actionIndex, reward, nextState, done } = this.replayBuffer[idx];
      let targetQ = reward;
      if (!done) {
        // Double-DQN: policyNet chooses argmax action, targetNet evaluates its Q-value
        const nextPolicyQ = this.policyNet.predict(nextState);
        let bestAct = 0;
        for (let a = 1; a < nextPolicyQ.length; a++) {
          if (nextPolicyQ[a] > nextPolicyQ[bestAct]) bestAct = a;
        }
        const nextTargetQ = this.targetNet.predict(nextState);
        targetQ = reward + this.gamma * nextTargetQ[bestAct];
      }

      const curQ = this.policyNet.predict(state)[actionIndex];
      const tdErr = Math.abs(targetQ - curQ);
      const prio = Math.min(20, Math.max(0.01, tdErr + 0.01));
      this.replayBuffer[idx].priority = prio;
      if (prio > this.maxPriority) this.maxPriority = prio;

      batch.push({ state, action: actionIndex, targetQ });
    }

    const loss = this.policyNet.trainBatch(batch, this.getEffectiveLearningRate());
    this.meanTdLoss = this.stepCount === 0 ? loss : 0.88 * this.meanTdLoss + 0.12 * loss;
    this.stepCount += 1;
    this.isTrained = true;
    this.perBeta = Math.min(1.0, this.perBeta + 0.0015);

    if (this.stepCount % this.targetUpdateFreq === 0) {
      this.targetNet.syncFrom(this.policyNet, 1.0);
    }
    if (this.epsilon > this.epsilonMin) {
      this.epsilon = Math.max(this.epsilonMin, this.epsilon * this.epsilonDecay);
    }

    return loss;
  }

  public markEpisodeComplete(): void {
    this.episodesCompleted += 1;
  }

  public getStabilityMetrics(): DistributedStabilityMetrics {
    const rStats = this.rewardEngine.getStats();
    return {
      stepCount: this.stepCount,
      episodesCompleted: this.episodesCompleted,
      replayBufferSize: this.replayBuffer.length,
      perEnabled: true,
      epsilon: Number(this.epsilon.toFixed(4)),
      effectiveLearningRate: Number(this.getEffectiveLearningRate().toFixed(6)),
      meanTdLoss: Number(this.meanTdLoss.toFixed(4)),
      meanQValue: Number(this.meanQValue.toFixed(3)),
      rewardRunningMean: Number(rStats.mean.toFixed(3)),
      rewardRunningStd: Number(rStats.std.toFixed(3)),
      actionSwitchCount: this.actionSwitchCount,
    };
  }

  public checkpoint(): object {
    return {
      stateDim: this.stateDim,
      actionDim: this.actionDim,
      policyNet: this.policyNet.toJSON(),
      rewardWeights: this.rewardEngine.weights,
      stepCount: this.stepCount,
      episodesCompleted: this.episodesCompleted,
      epsilon: this.epsilon,
      meanTdLoss: this.meanTdLoss,
      meanQValue: this.meanQValue,
      isTrained: this.isTrained,
      versionTag: this.versionTag,
    };
  }

  public loadCheckpoint(cp: any): void {
    if (!cp) return;
    if (cp.policyNet) {
      this.policyNet = NeuralNetwork.fromJSON(cp.policyNet);
      this.targetNet = this.policyNet.clone();
    }
    if (cp.rewardWeights) {
      this.rewardEngine.reset(cp.rewardWeights);
    }
    this.stepCount = cp.stepCount || 0;
    this.episodesCompleted = cp.episodesCompleted || 0;
    this.epsilon = typeof cp.epsilon === 'number' ? cp.epsilon : 0.08;
    this.meanTdLoss = cp.meanTdLoss || 0;
    this.meanQValue = cp.meanQValue || 0;
    this.isTrained = cp.isTrained ?? true;
    this.versionTag = cp.versionTag || 'v2.0-restored';
  }
}
