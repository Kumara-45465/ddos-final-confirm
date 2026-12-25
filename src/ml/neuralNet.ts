/**
 * Multi-Layer Perceptron (MLP) Neural Network with Adam Optimizer for Deep Q-Network
 */

export interface LayerWeights {
  weights: number[][]; // [outFeatures][inFeatures]
  biases: number[];     // [outFeatures]
}

export class NeuralNetwork {
  public layer1: LayerWeights;
  public layer2: LayerWeights;
  public layer3: LayerWeights;

  // Adam optimizer state
  private m1: LayerWeights;
  private v1: LayerWeights;
  private m2: LayerWeights;
  private v2: LayerWeights;
  private m3: LayerWeights;
  private v3: LayerWeights;
  private t = 0;

  // Hyperparameters
  public beta1 = 0.9;
  public beta2 = 0.999;
  public eps = 1e-8;

  constructor(
    public inDim: number,
    public h1Dim: number,
    public h2Dim: number,
    public outDim: number
  ) {
    this.layer1 = this.initLayer(h1Dim, inDim);
    this.layer2 = this.initLayer(h2Dim, h1Dim);
    this.layer3 = this.initLayer(outDim, h2Dim);

    this.m1 = this.zeroLayer(h1Dim, inDim);
    this.v1 = this.zeroLayer(h1Dim, inDim);
    this.m2 = this.zeroLayer(h2Dim, h1Dim);
    this.v2 = this.zeroLayer(h2Dim, h1Dim);
    this.m3 = this.zeroLayer(outDim, h2Dim);
    this.v3 = this.zeroLayer(outDim, h2Dim);
  }

  // He/Kaiming normal initialization
  private initLayer(outF: number, inF: number): LayerWeights {
    const std = Math.sqrt(2.0 / inF);
    const weights: number[][] = [];
    for (let i = 0; i < outF; i++) {
      const row: number[] = [];
      for (let j = 0; j < inF; j++) {
        // Box-Muller transform for Gaussian distribution
        const u1 = Math.max(1e-7, Math.random());
        const u2 = Math.random();
        const z0 = Math.sqrt(-2.0 * Math.log(u1)) * Math.cos(2.0 * Math.PI * u2);
        row.push(z0 * std);
      }
      weights.push(row);
    }
    const biases = new Array(outF).fill(0.01);
    return { weights, biases };
  }

  private zeroLayer(outF: number, inF: number): LayerWeights {
    return {
      weights: Array.from({ length: outF }, () => new Array(inF).fill(0)),
      biases: new Array(outF).fill(0),
    };
  }

  public clone(): NeuralNetwork {
    const copy = new NeuralNetwork(this.inDim, this.h1Dim, this.h2Dim, this.outDim);
    copy.layer1 = this.copyLayer(this.layer1);
    copy.layer2 = this.copyLayer(this.layer2);
    copy.layer3 = this.copyLayer(this.layer3);
    return copy;
  }

  public copyLayer(src: LayerWeights): LayerWeights {
    return {
      weights: src.weights.map((row) => [...row]),
      biases: [...src.biases],
    };
  }

  /**
   * Synchronize target weights towards source weights with factor tau
   * tau = 1.0 means full hard copy; tau < 1.0 is Polyak soft update
   */
  public syncFrom(source: NeuralNetwork, tau = 1.0): void {
    const blend = (target: LayerWeights, src: LayerWeights) => {
      for (let i = 0; i < target.weights.length; i++) {
        for (let j = 0; j < target.weights[i].length; j++) {
          target.weights[i][j] = tau * src.weights[i][j] + (1 - tau) * target.weights[i][j];
        }
        target.biases[i] = tau * src.biases[i] + (1 - tau) * target.biases[i];
      }
    };

    blend(this.layer1, source.layer1);
    blend(this.layer2, source.layer2);
    blend(this.layer3, source.layer3);
  }

  /**
   * Forward pass: computes Q-values for input state
   */
  public forward(x: number[]): {
    qValues: number[];
    h1: number[];
    h2: number[];
    z1: number[];
    z2: number[];
  } {
    // Layer 1: z1 = W1*x + b1, h1 = ReLU(z1)
    const z1 = new Array(this.h1Dim);
    const h1 = new Array(this.h1Dim);
    for (let i = 0; i < this.h1Dim; i++) {
      let sum = this.layer1.biases[i];
      const wRow = this.layer1.weights[i];
      for (let j = 0; j < this.inDim; j++) {
        sum += wRow[j] * x[j];
      }
      z1[i] = sum;
      h1[i] = sum > 0 ? sum : 0.01 * sum; // Leaky ReLU to avoid dying neurons
    }

    // Layer 2: z2 = W2*h1 + b2, h2 = ReLU(z2)
    const z2 = new Array(this.h2Dim);
    const h2 = new Array(this.h2Dim);
    for (let i = 0; i < this.h2Dim; i++) {
      let sum = this.layer2.biases[i];
      const wRow = this.layer2.weights[i];
      for (let j = 0; j < this.h1Dim; j++) {
        sum += wRow[j] * h1[j];
      }
      z2[i] = sum;
      h2[i] = sum > 0 ? sum : 0.01 * sum;
    }

    // Layer 3 (Output): q = W3*h2 + b3
    const qValues = new Array(this.outDim);
    for (let i = 0; i < this.outDim; i++) {
      let sum = this.layer3.biases[i];
      const wRow = this.layer3.weights[i];
      for (let j = 0; j < this.h2Dim; j++) {
        sum += wRow[j] * h2[j];
      }
      qValues[i] = sum;
    }

    return { qValues, h1, h2, z1, z2 };
  }

  /**
   * Predict Q-values directly
   */
  public predict(x: number[]): number[] {
    return this.forward(x).qValues;
  }

  /**
   * Train on a batch using Adam optimizer
   * Each item has: input state x, chosen action a, target Q-value y
   */
  public trainBatch(
    batch: { state: number[]; action: number; targetQ: number }[],
    lr = 0.001
  ): number {
    if (batch.length === 0) return 0;
    this.t += 1;

    // Gradient accumulators
    const gW1 = this.zeroLayer(this.h1Dim, this.inDim);
    const gW2 = this.zeroLayer(this.h2Dim, this.h1Dim);
    const gW3 = this.zeroLayer(this.outDim, this.h2Dim);

    let totalLoss = 0;

    for (const sample of batch) {
      const { qValues, h1, h2, z1, z2 } = this.forward(sample.state);
      const predQ = qValues[sample.action];
      const diff = predQ - sample.targetQ; // dLoss/dPred
      totalLoss += 0.5 * diff * diff;

      // dL/dq: only active for sample.action
      const dQ = new Array(this.outDim).fill(0);
      // Clip gradient to prevent explosion
      dQ[sample.action] = Math.max(-10, Math.min(10, diff));

      // Layer 3 grads
      const dH2 = new Array(this.h2Dim).fill(0);
      for (let i = 0; i < this.outDim; i++) {
        const dQi = dQ[i];
        if (dQi === 0) continue;
        gW3.biases[i] += dQi;
        for (let j = 0; j < this.h2Dim; j++) {
          gW3.weights[i][j] += dQi * h2[j];
          dH2[j] += dQi * this.layer3.weights[i][j];
        }
      }

      // Layer 2 grads
      const dH1 = new Array(this.h1Dim).fill(0);
      for (let i = 0; i < this.h2Dim; i++) {
        // Leaky ReLU derivative
        const dZ2i = dH2[i] * (z2[i] > 0 ? 1 : 0.01);
        gW2.biases[i] += dZ2i;
        for (let j = 0; j < this.h1Dim; j++) {
          gW2.weights[i][j] += dZ2i * h1[j];
          dH1[j] += dZ2i * this.layer2.weights[i][j];
        }
      }

      // Layer 1 grads
      for (let i = 0; i < this.h1Dim; i++) {
        const dZ1i = dH1[i] * (z1[i] > 0 ? 1 : 0.01);
        gW1.biases[i] += dZ1i;
        for (let j = 0; j < this.inDim; j++) {
          gW1.weights[i][j] += dZ1i * sample.state[j];
        }
      }
    }

    const batchSize = batch.length;
    const scale = 1.0 / batchSize;

    // Apply Adam update
    const applyAdam = (layer: LayerWeights, grad: LayerWeights, m: LayerWeights, v: LayerWeights) => {
      const correction1 = 1 - Math.pow(this.beta1, this.t);
      const correction2 = 1 - Math.pow(this.beta2, this.t);

      for (let i = 0; i < layer.weights.length; i++) {
        for (let j = 0; j < layer.weights[i].length; j++) {
          const g = grad.weights[i][j] * scale;
          m.weights[i][j] = this.beta1 * m.weights[i][j] + (1 - this.beta1) * g;
          v.weights[i][j] = this.beta2 * v.weights[i][j] + (1 - this.beta2) * g * g;

          const mHat = m.weights[i][j] / correction1;
          const vHat = v.weights[i][j] / correction2;

          layer.weights[i][j] -= (lr * mHat) / (Math.sqrt(vHat) + this.eps);
        }

        const gb = grad.biases[i] * scale;
        m.biases[i] = this.beta1 * m.biases[i] + (1 - this.beta1) * gb;
        v.biases[i] = this.beta2 * v.biases[i] + (1 - this.beta2) * gb * gb;

        const mHatB = m.biases[i] / correction1;
        const vHatB = v.biases[i] / correction2;

        layer.biases[i] -= (lr * mHatB) / (Math.sqrt(vHatB) + this.eps);
      }
    };

    applyAdam(this.layer1, gW1, this.m1, this.v1);
    applyAdam(this.layer2, gW2, this.m2, this.v2);
    applyAdam(this.layer3, gW3, this.m3, this.v3);

    return totalLoss / batchSize;
  }

  public toJSON(): object {
    return {
      inDim: this.inDim,
      h1Dim: this.h1Dim,
      h2Dim: this.h2Dim,
      outDim: this.outDim,
      layer1: this.layer1,
      layer2: this.layer2,
      layer3: this.layer3,
    };
  }

  public static fromJSON(data: any): NeuralNetwork {
    const net = new NeuralNetwork(data.inDim, data.h1Dim, data.h2Dim, data.outDim);
    net.layer1 = data.layer1;
    net.layer2 = data.layer2;
    net.layer3 = data.layer3;
    return net;
  }
}
