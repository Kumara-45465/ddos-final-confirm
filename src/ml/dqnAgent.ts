import { ActionType, DQNConfig, DefenseResponseAction } from './types.ts';
import { NeuralNetwork } from './neuralNet.ts';

export const DEFENSE_RESPONSE_ACTIONS: DefenseResponseAction[] = [
  'MONITOR',
  'ALERT',
  'RATE_LIMIT',
  'TEMPORARY_BLOCK',
  'ESCALATE_FOR_APPROVAL',
];

export interface Experience {
  state: number[];
  actionIndex: number;
  reward: number;
  nextState: number[];
  done: boolean;
  priority: number;
}

export class DQNAgent {
  public config: DQNConfig;
  public policyNet: NeuralNetwork;
  public targetNet: NeuralNetwork;
  private replayBuffer: Experience[] = [];
  private bufferIdx = 0;
  private stepCount = 0;
  public isTrained = false;

  // Prioritized Experience Replay & Adaptive Optimization Telemetry
  public usePER = true;
  private perAlpha = 0.6;
  private perBeta = 0.4;
  private maxPriority = 1.0;
  private lrDecay = 0.0004;
  private rewardCount = 0;
  private rewardMean = 0;
  private rewardM2 = 1;
  public emaTdLoss = 0;
  public lastMeanQ = 0;

  constructor(customConfig?: Partial<DQNConfig> & { usePER?: boolean }) {
    this.config = {
      stateDim: 21,
      actionDim: 5, // 0=MONITOR, 1=ALERT, 2=RATE_LIMIT, 3=TEMPORARY_BLOCK, 4=ESCALATE_FOR_APPROVAL
      hiddenDim1: 48,
      hiddenDim2: 24,
      learningRate: 0.001,
      gamma: 0.95,
      epsilon: 1.0,
      epsilonMin: 0.05,
      epsilonDecay: 0.995,
      replayBufferSize: 8000,
      batchSize: 32,
      targetUpdateFreq: 40,
      ...customConfig,
    };
    if (typeof customConfig?.usePER === 'boolean') {
      this.usePER = customConfig.usePER;
    }

    this.policyNet = new NeuralNetwork(
      this.config.stateDim,
      this.config.hiddenDim1,
      this.config.hiddenDim2,
      this.config.actionDim
    );

    this.targetNet = this.policyNet.clone();
  }

  public reset(keepWeights = false): void {
    if (!keepWeights) {
      this.policyNet = new NeuralNetwork(
        this.config.stateDim,
        this.config.hiddenDim1,
        this.config.hiddenDim2,
        this.config.actionDim
      );
      this.targetNet = this.policyNet.clone();
      this.isTrained = false;
    }
    this.replayBuffer = [];
    this.bufferIdx = 0;
    this.stepCount = 0;
    this.config.epsilon = 1.0;
    this.maxPriority = 1.0;
    this.perBeta = 0.4;
    this.emaTdLoss = 0;
    this.lastMeanQ = 0;
    this.rewardCount = 0;
    this.rewardMean = 0;
    this.rewardM2 = 1;
  }

  private adaptInputVector(state: number[]): number[] {
    if (state.length === this.config.stateDim) return state;
    if (state.length > this.config.stateDim) return state.slice(0, this.config.stateDim);
    return [...state, ...new Array(this.config.stateDim - state.length).fill(0)];
  }

  private updateRewardStats(r: number): void {
    this.rewardCount += 1;
    const delta = r - this.rewardMean;
    this.rewardMean += delta / this.rewardCount;
    const delta2 = r - this.rewardMean;
    this.rewardM2 += delta * delta2;
  }

  public getEffectiveLearningRate(): number {
    return Math.max(0.0001, this.config.learningRate / (1 + this.lrDecay * this.stepCount));
  }

  /**
   * Epsilon-greedy action selection across all response actions.
   * Binary detection verdict `action`: 0 = Benign/Monitor, 1 = DDoS/Defend.
   */
  public selectAction(
    state: number[],
    forceGreedy = false
  ): {
    action: ActionType;
    actionIndex: number;
    recommendedResponse: DefenseResponseAction;
    qValues: number[];
    confidence: number;
    isExploration: boolean;
  } {
    const safeState = this.adaptInputVector(state);
    const qValues = this.policyNet.predict(safeState);
    this.lastMeanQ = qValues.reduce((s, v) => s + v, 0) / Math.max(1, qValues.length);

    if (!forceGreedy && Math.random() < this.config.epsilon) {
      const randIdx = Math.floor(Math.random() * this.config.actionDim);
      const recommendedResponse = DEFENSE_RESPONSE_ACTIONS[randIdx] || 'MONITOR';
      const binaryAction: ActionType = randIdx === 0 ? 0 : 1;
      return {
        action: binaryAction,
        actionIndex: randIdx,
        recommendedResponse,
        qValues,
        confidence: 0.5,
        isExploration: true,
      };
    }

    // Greedy argmax across actionDim
    let bestIdx = 0;
    let bestQ = qValues[0];
    for (let i = 1; i < qValues.length; i++) {
      if (qValues[i] > bestQ) {
        bestQ = qValues[i];
        bestIdx = i;
      }
    }

    // Softmax confidence over Q-values (temperature 2.0)
    const temp = 2.0;
    const maxLogit = Math.max(...qValues.map((q) => Math.min(20, Math.max(-20, q / temp))));
    const exps = qValues.map((q) => Math.exp(Math.min(20, Math.max(-20, q / temp)) - maxLogit));
    const sumExp = exps.reduce((a, b) => a + b, 0) || 1;
    const probs = exps.map((e) => e / sumExp);

    const binaryAction: ActionType = bestIdx === 0 ? 0 : 1;
    const attackProb = probs.slice(1).reduce((a, b) => a + b, 0);
    const confidence = binaryAction === 1 ? Math.max(probs[bestIdx], attackProb) : probs[0];

    const recommendedResponse: DefenseResponseAction =
      this.config.actionDim === 2
        ? binaryAction === 1
          ? 'TEMPORARY_BLOCK'
          : 'MONITOR'
        : DEFENSE_RESPONSE_ACTIONS[bestIdx] || 'MONITOR';

    return {
      action: binaryAction,
      actionIndex: bestIdx,
      recommendedResponse,
      qValues,
      confidence: Math.max(0.5, Math.min(0.99, confidence)),
      isExploration: false,
    };
  }

  public remember(
    state: number[],
    actionOrIndex: number,
    reward: number,
    nextState: number[],
    done: boolean
  ): void {
    this.updateRewardStats(reward);
    const exp: Experience = {
      state: this.adaptInputVector(state),
      actionIndex: Math.max(0, Math.min(this.config.actionDim - 1, actionOrIndex)),
      reward,
      nextState: this.adaptInputVector(nextState),
      done,
      priority: this.maxPriority,
    };

    if (this.replayBuffer.length < this.config.replayBufferSize) {
      this.replayBuffer.push(exp);
    } else {
      this.replayBuffer[this.bufferIdx] = exp;
      this.bufferIdx = (this.bufferIdx + 1) % this.config.replayBufferSize;
    }
  }

  public replay(): number {
    if (this.replayBuffer.length < this.config.batchSize) {
      return 0;
    }

    const bufLen = this.replayBuffer.length;
    const batch: { state: number[]; action: number; targetQ: number }[] = [];
    const sampledIndices: number[] = [];

    if (this.usePER) {
      const weights = this.replayBuffer.map((e) => Math.pow(Math.max(1e-4, e.priority), this.perAlpha));
      const totalWeight = weights.reduce((a, b) => a + b, 0) || 1;
      for (let i = 0; i < this.config.batchSize; i++) {
        let pick = Math.random() * totalWeight;
        let idx = 0;
        for (let j = 0; j < bufLen; j++) {
          pick -= weights[j];
          if (pick <= 0) {
            idx = j;
            break;
          }
        }
        sampledIndices.push(idx);
      }
      this.perBeta = Math.min(1.0, this.perBeta + 0.001);
    } else {
      for (let i = 0; i < this.config.batchSize; i++) {
        sampledIndices.push(Math.floor(Math.random() * bufLen));
      }
    }

    for (const idx of sampledIndices) {
      const { state, actionIndex, reward, nextState, done } = this.replayBuffer[idx];
      let targetQ = reward;
      if (!done) {
        // Double-DQN target: select best action with policyNet, evaluate value with targetNet
        const nextPolicyQ = this.policyNet.predict(nextState);
        let bestNextAction = 0;
        for (let a = 1; a < nextPolicyQ.length; a++) {
          if (nextPolicyQ[a] > nextPolicyQ[bestNextAction]) bestNextAction = a;
        }
        const nextTargetQ = this.targetNet.predict(nextState);
        targetQ = reward + this.config.gamma * nextTargetQ[bestNextAction];
      }

      // Update PER priority proportional to TD error
      const curQ = this.policyNet.predict(state)[actionIndex];
      const tdErr = Math.abs(targetQ - curQ);
      const newPrio = Math.min(20, Math.max(0.01, tdErr + 0.01));
      this.replayBuffer[idx].priority = newPrio;
      if (newPrio > this.maxPriority) this.maxPriority = newPrio;

      batch.push({ state, action: actionIndex, targetQ });
    }

    const loss = this.policyNet.trainBatch(batch, this.getEffectiveLearningRate());
    this.emaTdLoss = this.stepCount === 0 ? loss : 0.9 * this.emaTdLoss + 0.1 * loss;
    this.stepCount++;
    this.isTrained = true;

    if (this.stepCount % this.config.targetUpdateFreq === 0) {
      this.targetNet.syncFrom(this.policyNet, 1.0);
    }

    if (this.config.epsilon > this.config.epsilonMin) {
      this.config.epsilon = Math.max(this.config.epsilonMin, this.config.epsilon * this.config.epsilonDecay);
    }

    return loss;
  }

  public getReplayBufferSize(): number {
    return this.replayBuffer.length;
  }

  public getStepCount(): number {
    return this.stepCount;
  }

  public checkpoint(): object {
    return {
      config: this.config,
      policyNet: this.policyNet.toJSON(),
      stepCount: this.stepCount,
      isTrained: this.isTrained,
      usePER: this.usePER,
      emaTdLoss: this.emaTdLoss,
      lastMeanQ: this.lastMeanQ,
    };
  }

  public loadCheckpoint(checkpoint: any): void {
    if (checkpoint.config) {
      this.config = { ...this.config, ...checkpoint.config };
    }
    if (checkpoint.policyNet) {
      this.policyNet = NeuralNetwork.fromJSON(checkpoint.policyNet);
      this.targetNet = this.policyNet.clone();
    }
    this.stepCount = checkpoint.stepCount || 0;
    this.isTrained = checkpoint.isTrained ?? true;
    if (typeof checkpoint.usePER === 'boolean') this.usePER = checkpoint.usePER;
    if (typeof checkpoint.emaTdLoss === 'number') this.emaTdLoss = checkpoint.emaTdLoss;
    if (typeof checkpoint.lastMeanQ === 'number') this.lastMeanQ = checkpoint.lastMeanQ;
  }
}
