import { NetworkFlowRecord, ActionType, DefenseResponseAction, PerformanceMetrics } from './types.ts';
import { DataPreprocessor } from './preprocessor.ts';
import { RewardEngine } from './adaptiveReward.ts';

export interface StepResult {
  nextState: number[];
  reward: number;
  done: boolean;
  actualLabel: ActionType;
  isCorrect: boolean;
  trafficId: string;
  category: 'TP' | 'TN' | 'FP' | 'FN';
  stage: number;
}

export class NetworkFlowEnv {
  private records: NetworkFlowRecord[] = [];
  private preprocessor: DataPreprocessor;
  private rewardEngine: RewardEngine;
  private currentIdx = 0;
  private episodeLength: number;
  private stepsInEpisode = 0;

  constructor(
    records: NetworkFlowRecord[],
    preprocessor: DataPreprocessor,
    rewardEngine: RewardEngine,
    episodeLength = 100
  ) {
    this.records = records;
    this.preprocessor = preprocessor;
    this.rewardEngine = rewardEngine;
    this.episodeLength = Math.max(1, Math.min(episodeLength, Math.max(1, records.length)));
  }

  public setRecords(records: NetworkFlowRecord[]): void {
    this.records = records;
    this.episodeLength = Math.max(1, Math.min(this.episodeLength, Math.max(1, records.length)));
    this.currentIdx = 0;
  }

  public reset(randomStart = true): number[] {
    this.stepsInEpisode = 0;
    if (this.records.length === 0) {
      return new Array(this.preprocessor.featureDim).fill(0);
    }

    if (randomStart) {
      const maxStart = Math.max(0, this.records.length - this.episodeLength);
      this.currentIdx = Math.floor(Math.random() * (maxStart + 1));
    } else {
      this.currentIdx = 0;
    }

    return this.preprocessor.transform(this.records[this.currentIdx]);
  }

  public step(action: ActionType, responseAction?: DefenseResponseAction): StepResult {
    const currentRecord = this.records[this.currentIdx];
    const actual = currentRecord.actualLabel;

    const evalRes = this.rewardEngine.evaluate(action, actual);
    let shapedReward = evalRes.reward;

    // Shape reward further when 5-action defense response is evaluated
    if (responseAction) {
      if (actual === 0) {
        if (responseAction === 'MONITOR') shapedReward += 2;
        else if (responseAction === 'TEMPORARY_BLOCK') shapedReward -= 10; // Heavy penalty for blocking benign traffic
        else if (responseAction === 'RATE_LIMIT') shapedReward -= 5;
      } else {
        const sev = currentRecord.severityLevel || 'High';
        if ((sev === 'High' || sev === 'Critical') && (responseAction === 'TEMPORARY_BLOCK' || responseAction === 'ESCALATE_FOR_APPROVAL')) {
          shapedReward += 4;
        } else if ((sev === 'Low' || sev === 'Moderate') && (responseAction === 'RATE_LIMIT' || responseAction === 'ALERT')) {
          shapedReward += 3;
        } else if (responseAction === 'MONITOR') {
          shapedReward -= 5;
        }
      }
    }

    this.stepsInEpisode++;
    this.currentIdx = (this.currentIdx + 1) % this.records.length;
    const done = this.stepsInEpisode >= this.episodeLength;

    const nextRecord = this.records[this.currentIdx];
    const nextState = this.preprocessor.transform(nextRecord);

    return {
      nextState,
      reward: shapedReward,
      done,
      actualLabel: actual,
      isCorrect: evalRes.isCorrect,
      trafficId: currentRecord.id,
      category: evalRes.category,
      stage: currentRecord.stage || 1,
    };
  }

  public getCurrentRecord(): NetworkFlowRecord | null {
    if (this.records.length === 0) return null;
    return this.records[this.currentIdx];
  }

  public static calculateMetrics(
    predictions: { prediction: ActionType; actual: ActionType; reward: number }[]
  ): PerformanceMetrics {
    let tp = 0;
    let tn = 0;
    let fp = 0;
    let fn = 0;
    let cumulativeReward = 0;

    for (const p of predictions) {
      cumulativeReward += p.reward;
      if (p.prediction === 1 && p.actual === 1) tp++;
      else if (p.prediction === 0 && p.actual === 0) tn++;
      else if (p.prediction === 1 && p.actual === 0) fp++;
      else fn++;
    }

    const totalCount = predictions.length;
    const accuracy = totalCount > 0 ? (tp + tn) / totalCount : 0;
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
    const fnr = tp + fn > 0 ? fn / (tp + fn) : 0;
    const avgReward = totalCount > 0 ? cumulativeReward / totalCount : 0;

    return {
      totalCount,
      accuracy,
      precision,
      recall,
      f1Score,
      fpr,
      fnr,
      tp,
      tn,
      fp,
      fn,
      cumulativeReward,
      avgReward,
      confusionMatrix: { tp, tn, fp, fn },
    };
  }
}
