import { RewardConfig, ActionType } from './types.ts';

export interface RewardTelemetry {
  currentTP: number;
  currentTN: number;
  currentFP: number;
  currentFN: number;
  adaptiveActive: boolean;
  recentFPR: number;
  recentFNR: number;
  recentAccuracy: number;
  adjustmentLog: string[];
}

export class RewardEngine {
  public config: RewardConfig;
  private history: { prediction: ActionType; actual: ActionType; timestamp: number }[] = [];
  private adjustmentLog: string[] = [];

  // Dynamic values that can adapt
  public activePenaltyFN: number;
  public activePenaltyFP: number;

  constructor(customConfig?: Partial<RewardConfig>) {
    this.config = {
      rewardTP: 10,
      rewardTN: 5,
      penaltyFP: -5,
      penaltyFN: -15,
      adaptiveEnabled: false,
      adaptiveWindowSize: 40,
      fnThreshold: 0.12,
      fpThreshold: 0.12,
      fnPenaltyStep: 2.0,
      fpPenaltyStep: 1.0,
      minPenaltyFN: -30,
      maxPenaltyFN: -10,
      minPenaltyFP: -20,
      maxPenaltyFP: -3,
      ...customConfig,
    };

    this.activePenaltyFN = this.config.penaltyFN;
    this.activePenaltyFP = this.config.penaltyFP;
  }

  /**
   * Reset the reward engine to initial or custom state
   */
  public reset(customConfig?: Partial<RewardConfig>): void {
    if (customConfig) {
      this.config = { ...this.config, ...customConfig };
    }
    this.activePenaltyFN = this.config.penaltyFN;
    this.activePenaltyFP = this.config.penaltyFP;
    this.history = [];
    this.adjustmentLog = [];
  }

  /**
   * Calculate reward/penalty for a given prediction and actual ground-truth label
   */
  public evaluate(prediction: ActionType, actual: ActionType): {
    reward: number;
    category: 'TP' | 'TN' | 'FP' | 'FN';
    isCorrect: boolean;
    appliedPenaltyFN: number;
    appliedPenaltyFP: number;
  } {
    let reward = 0;
    let category: 'TP' | 'TN' | 'FP' | 'FN';
    const isCorrect = prediction === actual;

    if (prediction === 1 && actual === 1) {
      // True Positive: Correct DDoS detected
      reward = this.config.rewardTP;
      category = 'TP';
    } else if (prediction === 0 && actual === 0) {
      // True Negative: Correct Normal identified
      reward = this.config.rewardTN;
      category = 'TN';
    } else if (prediction === 1 && actual === 0) {
      // False Positive: Normal incorrectly flagged as DDoS
      reward = this.config.adaptiveEnabled ? this.activePenaltyFP : this.config.penaltyFP;
      category = 'FP';
    } else {
      // False Negative: DDoS missed and labeled Normal
      reward = this.config.adaptiveEnabled ? this.activePenaltyFN : this.config.penaltyFN;
      category = 'FN';
    }

    // Record decision in sliding window
    this.history.push({ prediction, actual, timestamp: Date.now() });
    if (this.history.length > this.config.adaptiveWindowSize * 3) {
      this.history.shift();
    }

    // Trigger adaptive tuning if enabled
    if (this.config.adaptiveEnabled) {
      this.adapt();
    }

    return {
      reward,
      category,
      isCorrect,
      appliedPenaltyFN: this.config.adaptiveEnabled ? this.activePenaltyFN : this.config.penaltyFN,
      appliedPenaltyFP: this.config.adaptiveEnabled ? this.activePenaltyFP : this.config.penaltyFP,
    };
  }

  /**
   * Consequence-based adaptive penalty adjustment
   */
  private adapt(): void {
    if (this.history.length < 15) return; // Need minimal observation window

    const window = this.history.slice(-this.config.adaptiveWindowSize);
    let fp = 0;
    let fn = 0;
    let actualPositives = 0;
    let actualNegatives = 0;
    let correct = 0;

    for (const h of window) {
      if (h.actual === 1) {
        actualPositives++;
        if (h.prediction === 0) fn++;
      } else {
        actualNegatives++;
        if (h.prediction === 1) fp++;
      }
      if (h.prediction === h.actual) correct++;
    }

    const fnr = actualPositives > 0 ? fn / actualPositives : 0;
    const fpr = actualNegatives > 0 ? fp / actualNegatives : 0;

    // Rule 1: High Missed DDoS (False Negatives) -> Increase penalty for missing attacks
    if (fnr > this.config.fnThreshold) {
      const prev = this.activePenaltyFN;
      this.activePenaltyFN = Math.max(
        this.config.minPenaltyFN,
        this.activePenaltyFN - this.config.fnPenaltyStep
      );
      if (prev !== this.activePenaltyFN) {
        this.logAdjustment(
          `Elevated FNR ${(fnr * 100).toFixed(1)}% > ${(this.config.fnThreshold * 100).toFixed(0)}%. Scaled FN penalty from ${prev} to ${this.activePenaltyFN}`
        );
      }
    } else if (fnr < this.config.fnThreshold * 0.5 && this.activePenaltyFN < this.config.penaltyFN) {
      // Relax back slowly towards baseline penalty
      this.activePenaltyFN = Math.min(this.config.penaltyFN, this.activePenaltyFN + 0.5);
    }

    // Rule 2: High False Alarms (False Positives) -> Increase penalty for blocking benign users
    if (fpr > this.config.fpThreshold) {
      const prev = this.activePenaltyFP;
      this.activePenaltyFP = Math.max(
        this.config.minPenaltyFP,
        this.activePenaltyFP - this.config.fpPenaltyStep
      );
      if (prev !== this.activePenaltyFP) {
        this.logAdjustment(
          `Elevated FPR ${(fpr * 100).toFixed(1)}% > ${(this.config.fpThreshold * 100).toFixed(0)}%. Scaled FP penalty from ${prev} to ${this.activePenaltyFP}`
        );
      }
    } else if (fpr < this.config.fpThreshold * 0.5 && this.activePenaltyFP < this.config.penaltyFP) {
      // Relax back slowly towards baseline penalty
      this.activePenaltyFP = Math.min(this.config.penaltyFP, this.activePenaltyFP + 0.25);
    }
  }

  private logAdjustment(msg: string): void {
    this.adjustmentLog.push(`[${new Date().toLocaleTimeString()}] ${msg}`);
    if (this.adjustmentLog.length > 50) this.adjustmentLog.shift();
  }

  public getTelemetry(): RewardTelemetry {
    const window = this.history.slice(-this.config.adaptiveWindowSize);
    let fp = 0;
    let fn = 0;
    let actualPositives = 0;
    let actualNegatives = 0;
    let correct = 0;

    for (const h of window) {
      if (h.actual === 1) {
        actualPositives++;
        if (h.prediction === 0) fn++;
      } else {
        actualNegatives++;
        if (h.prediction === 1) fp++;
      }
      if (h.prediction === h.actual) correct++;
    }

    const recentFNR = actualPositives > 0 ? fn / actualPositives : 0;
    const recentFPR = actualNegatives > 0 ? fp / actualNegatives : 0;
    const recentAccuracy = window.length > 0 ? correct / window.length : 1.0;

    return {
      currentTP: this.config.rewardTP,
      currentTN: this.config.rewardTN,
      currentFP: this.config.adaptiveEnabled ? this.activePenaltyFP : this.config.penaltyFP,
      currentFN: this.config.adaptiveEnabled ? this.activePenaltyFN : this.config.penaltyFN,
      adaptiveActive: this.config.adaptiveEnabled,
      recentFPR,
      recentFNR,
      recentAccuracy,
      adjustmentLog: [...this.adjustmentLog],
    };
  }
}
