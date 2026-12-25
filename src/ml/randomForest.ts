/**
 * Random Forest Classifier for Binary + Multi-Class DDoS Detection
 * Supports balanced bootstrap sampling for imbalanced datasets (e.g. TSD-DDoS 2026)
 * and full JSON serialization for model versioning & rollback.
 */

export interface TreeNode {
  isLeaf: boolean;
  prediction?: 0 | 1;
  probability?: number;
  labelClass?: string;
  featureIndex?: number;
  threshold?: number;
  left?: TreeNode;
  right?: TreeNode;
}

export class DecisionTree {
  public root: TreeNode | null = null;
  private maxDepth: number;
  private minSamplesSplit: number;

  constructor(maxDepth = 7, minSamplesSplit = 4) {
    this.maxDepth = maxDepth;
    this.minSamplesSplit = minSamplesSplit;
  }

  public train(X: number[][], y: (0 | 1)[], labels?: string[], maxFeatures?: number): void {
    this.root = this.buildTree(X, y, labels, 0, maxFeatures);
  }

  private majorityString(labels: string[] | undefined, fallback: string): string {
    if (!labels || labels.length === 0) return fallback;
    const counts: Record<string, number> = {};
    let best = fallback;
    let bestCount = -1;
    for (const l of labels) {
      counts[l] = (counts[l] || 0) + 1;
      if (counts[l] > bestCount) {
        bestCount = counts[l];
        best = l;
      }
    }
    return best;
  }

  private buildTree(
    X: number[][],
    y: (0 | 1)[],
    labels: string[] | undefined,
    depth: number,
    maxFeatures?: number
  ): TreeNode {
    const numSamples = y.length;
    const numPositive = y.reduce<number>((acc, v) => acc + v, 0);
    const probPositive = numSamples > 0 ? numPositive / numSamples : 0;
    const majorityClass: 0 | 1 = probPositive >= 0.5 ? 1 : 0;
    const majorityLabel = this.majorityString(labels, majorityClass === 1 ? 'SYN_FLOOD' : 'BENIGN');

    if (
      depth >= this.maxDepth ||
      numSamples < this.minSamplesSplit ||
      numPositive === 0 ||
      numPositive === numSamples
    ) {
      return {
        isLeaf: true,
        prediction: majorityClass,
        probability: probPositive,
        labelClass: majorityLabel,
      };
    }

    const numFeats = X[0].length;
    const featSubsetSize = maxFeatures || Math.max(1, Math.floor(Math.sqrt(numFeats)));
    const pool = Array.from({ length: numFeats }, (_, i) => i);
    const chosenFeatures: number[] = [];
    for (let i = 0; i < featSubsetSize && pool.length > 0; i++) {
      const idx = Math.floor(Math.random() * pool.length);
      chosenFeatures.push(pool.splice(idx, 1)[0]);
    }

    let bestGini = 1.0;
    let bestFeature = -1;
    let bestThreshold = 0;
    let bestSplits: { leftIdxs: number[]; rightIdxs: number[] } | null = null;
    const currentGini = this.calcGini(y);

    for (const featIdx of chosenFeatures) {
      const vals = X.map((row) => row[featIdx]);
      vals.sort((a, b) => a - b);
      const thresholds: number[] = [];
      const step = Math.max(1, Math.floor(vals.length / 8));
      for (let s = step; s < vals.length; s += step) {
        const th = (vals[s - 1] + vals[s]) / 2;
        if (thresholds.length === 0 || th !== thresholds[thresholds.length - 1]) {
          thresholds.push(th);
        }
      }

      for (const th of thresholds) {
        const leftIdxs: number[] = [];
        const rightIdxs: number[] = [];
        for (let i = 0; i < numSamples; i++) {
          if (X[i][featIdx] <= th) leftIdxs.push(i);
          else rightIdxs.push(i);
        }

        if (leftIdxs.length === 0 || rightIdxs.length === 0) continue;

        const leftY = leftIdxs.map((i) => y[i]);
        const rightY = rightIdxs.map((i) => y[i]);

        const weightedGini =
          (leftY.length / numSamples) * this.calcGini(leftY) +
          (rightY.length / numSamples) * this.calcGini(rightY);

        if (weightedGini < bestGini) {
          bestGini = weightedGini;
          bestFeature = featIdx;
          bestThreshold = th;
          bestSplits = { leftIdxs, rightIdxs };
        }
      }
    }

    if (!bestSplits || currentGini - bestGini < 0.0005) {
      return {
        isLeaf: true,
        prediction: majorityClass,
        probability: probPositive,
        labelClass: majorityLabel,
      };
    }

    const leftX = bestSplits.leftIdxs.map((i) => X[i]);
    const leftY = bestSplits.leftIdxs.map((i) => y[i]);
    const leftLabels = labels ? bestSplits.leftIdxs.map((i) => labels[i]) : undefined;

    const rightX = bestSplits.rightIdxs.map((i) => X[i]);
    const rightY = bestSplits.rightIdxs.map((i) => y[i]);
    const rightLabels = labels ? bestSplits.rightIdxs.map((i) => labels[i]) : undefined;

    return {
      isLeaf: false,
      featureIndex: bestFeature,
      threshold: bestThreshold,
      left: this.buildTree(leftX, leftY, leftLabels, depth + 1, maxFeatures),
      right: this.buildTree(rightX, rightY, rightLabels, depth + 1, maxFeatures),
    };
  }

  private calcGini(y: (0 | 1)[]): number {
    if (y.length === 0) return 0;
    const p1 = y.reduce<number>((acc, v) => acc + v, 0) / y.length;
    const p0 = 1 - p1;
    return 1 - (p0 * p0 + p1 * p1);
  }

  public predict(x: number[]): { prediction: 0 | 1; probability: number; labelClass?: string } {
    let node = this.root;
    if (!node) return { prediction: 0, probability: 0.5, labelClass: 'BENIGN' };

    while (!node.isLeaf) {
      if (node.featureIndex === undefined || node.threshold === undefined) break;
      const val = x[node.featureIndex] ?? 0;
      if (val <= node.threshold) {
        node = node.left || node;
      } else {
        node = node.right || node;
      }
    }

    return {
      prediction: node.prediction ?? 0,
      probability: node.probability ?? 0.5,
      labelClass: node.labelClass,
    };
  }
}

export class RandomForestBaseline {
  private trees: DecisionTree[] = [];
  public numTrees: number;
  public maxDepth: number;
  public isTrained = false;

  constructor(numTrees = 15, maxDepth = 7) {
    this.numTrees = numTrees;
    this.maxDepth = maxDepth;
  }

  /**
   * Trains Random Forest with optional class-balanced bootstrap sampling
   * so minority attack classes in imbalanced datasets (like TSD-DDoS 2026) are learned accurately.
   */
  public train(X: number[][], y: (0 | 1)[], labels?: string[], balancedBootstrap = true): void {
    if (X.length === 0 || y.length === 0) return;
    this.trees = [];
    const n = X.length;

    const posIndices: number[] = [];
    const negIndices: number[] = [];
    for (let i = 0; i < n; i++) {
      if (y[i] === 1) posIndices.push(i);
      else negIndices.push(i);
    }

    const useBalanced = balancedBootstrap && posIndices.length > 0 && negIndices.length > 0;
    const sampleSizePerTree = Math.min(2000, n);

    for (let t = 0; t < this.numTrees; t++) {
      const sampleX: number[][] = [];
      const sampleY: (0 | 1)[] = [];
      const sampleLabels: string[] = [];

      if (useBalanced) {
        const half = Math.max(10, Math.floor(sampleSizePerTree / 2));
        for (let i = 0; i < half; i++) {
          const pIdx = posIndices[Math.floor(Math.random() * posIndices.length)];
          sampleX.push(X[pIdx]);
          sampleY.push(y[pIdx]);
          if (labels) sampleLabels.push(labels[pIdx]);

          const nIdx = negIndices[Math.floor(Math.random() * negIndices.length)];
          sampleX.push(X[nIdx]);
          sampleY.push(y[nIdx]);
          if (labels) sampleLabels.push(labels[nIdx]);
        }
      } else {
        for (let i = 0; i < sampleSizePerTree; i++) {
          const randIdx = Math.floor(Math.random() * n);
          sampleX.push(X[randIdx]);
          sampleY.push(y[randIdx]);
          if (labels) sampleLabels.push(labels[randIdx]);
        }
      }

      const tree = new DecisionTree(this.maxDepth, 4);
      tree.train(sampleX, sampleY, labels ? sampleLabels : undefined);
      this.trees.push(tree);
    }

    this.isTrained = true;
  }

  public predict(x: number[]): { prediction: 0 | 1; confidence: number; predictedLabel: string } {
    if (!this.isTrained || this.trees.length === 0) {
      return { prediction: 0, confidence: 0.5, predictedLabel: 'BENIGN' };
    }

    let positiveVotes = 0;
    let sumProb = 0;
    const labelVotes: Record<string, number> = {};

    for (const tree of this.trees) {
      const res = tree.predict(x);
      if (res.prediction === 1) positiveVotes++;
      sumProb += res.probability;
      if (res.labelClass) {
        labelVotes[res.labelClass] = (labelVotes[res.labelClass] || 0) + 1;
      }
    }

    const avgProb = sumProb / this.trees.length;
    const voteRatio = positiveVotes / this.trees.length;
    const prediction: 0 | 1 = voteRatio >= 0.5 ? 1 : 0;
    const confidence = prediction === 1 ? avgProb : 1 - avgProb;

    let topLabel = prediction === 1 ? 'SYN_FLOOD' : 'BENIGN';
    let topVotes = -1;
    for (const [lbl, cnt] of Object.entries(labelVotes)) {
      if (cnt > topVotes) {
        topVotes = cnt;
        topLabel = lbl;
      }
    }

    return {
      prediction,
      confidence: Math.max(0.5, Math.min(0.99, confidence)),
      predictedLabel: topLabel,
    };
  }

  public toJSON(): object {
    return {
      numTrees: this.numTrees,
      maxDepth: this.maxDepth,
      isTrained: this.isTrained,
      roots: this.trees.map((t) => t.root),
    };
  }

  public static fromJSON(data: any): RandomForestBaseline {
    const rf = new RandomForestBaseline(data.numTrees || 15, data.maxDepth || 7);
    rf.isTrained = Boolean(data.isTrained);
    if (Array.isArray(data.roots)) {
      rf.trees = data.roots.map((root: TreeNode | null) => {
        const tree = new DecisionTree(rf.maxDepth, 4);
        tree.root = root;
        return tree;
      });
    }
    return rf;
  }
}
