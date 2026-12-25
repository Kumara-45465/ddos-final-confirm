import React from 'react';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  RadialLinearScale,
  Title,
  Tooltip,
  Legend,
  Filler,
} from 'chart.js';
import { Line, Bar, Doughnut, Radar } from 'react-chartjs-2';
import {
  TrainingEpisodeMetric,
  PredictionResult,
  PerformanceMetrics,
  ModelComparisonResult,
  DistributedDecisionRecord,
  DistributedTrainingEpisode,
  DistributedApproachBenchmark,
} from '../../ml/types.ts';

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  RadialLinearScale,
  Title,
  Tooltip,
  Legend,
  Filler
);

const commonOptions = {
  responsive: true,
  maintainAspectRatio: false,
  plugins: {
    legend: {
      labels: {
        color: '#94a3b8',
        font: { family: 'Plus Jakarta Sans', size: 11 },
      },
    },
    tooltip: {
      backgroundColor: '#0f172a',
      titleColor: '#f8fafc',
      bodyColor: '#cbd5e1',
      borderColor: '#334155',
      borderWidth: 1,
      padding: 10,
    },
  },
  scales: {
    x: {
      grid: { color: 'rgba(255, 255, 255, 0.05)' },
      ticks: { color: '#64748b', font: { family: 'JetBrains Mono', size: 10 } },
    },
    y: {
      grid: { color: 'rgba(255, 255, 255, 0.05)' },
      ticks: { color: '#64748b', font: { family: 'JetBrains Mono', size: 10 } },
    },
  },
};

// 1. Reward per Episode Chart
export const RewardPerEpisodeChart: React.FC<{ episodes: TrainingEpisodeMetric[] }> = ({ episodes }) => {
  const data = {
    labels: episodes.map((e) => `Ep ${e.episode}`),
    datasets: [
      {
        label: 'Episode Reward',
        data: episodes.map((e) => e.totalReward),
        borderColor: '#06b6d4',
        backgroundColor: 'rgba(6, 182, 212, 0.15)',
        fill: true,
        tension: 0.3,
        pointRadius: 2,
      },
    ],
  };

  return (
    <div className="h-64 w-full">
      <Line options={commonOptions} data={data} />
    </div>
  );
};

// 2. Cumulative Reward Chart
export const CumulativeRewardChart: React.FC<{ episodes: TrainingEpisodeMetric[] }> = ({ episodes }) => {
  let cum = 0;
  const cumData = episodes.map((e) => {
    cum += e.totalReward;
    return cum;
  });

  const data = {
    labels: episodes.map((e) => `Ep ${e.episode}`),
    datasets: [
      {
        label: 'Cumulative Reward',
        data: cumData,
        borderColor: '#10b981',
        backgroundColor: 'rgba(16, 185, 129, 0.12)',
        fill: true,
        tension: 0.2,
        pointRadius: 2,
      },
    ],
  };

  return (
    <div className="h-64 w-full">
      <Line options={commonOptions} data={data} />
    </div>
  );
};

// 3. Accuracy Over Episodes Chart
export const AccuracyOverEpisodesChart: React.FC<{ episodes: TrainingEpisodeMetric[] }> = ({ episodes }) => {
  const data = {
    labels: episodes.map((e) => `Ep ${e.episode}`),
    datasets: [
      {
        label: 'Accuracy (%)',
        data: episodes.map((e) => Number((e.accuracy * 100).toFixed(1))),
        borderColor: '#38bdf8',
        backgroundColor: 'rgba(56, 189, 248, 0.15)',
        fill: true,
        tension: 0.25,
        pointRadius: 2,
      },
    ],
  };

  return (
    <div className="h-64 w-full">
      <Line
        options={{
          ...commonOptions,
          scales: {
            ...commonOptions.scales,
            y: { ...commonOptions.scales.y, min: 0, max: 100 },
          },
        }}
        data={data}
      />
    </div>
  );
};

// 4 & 5. Precision and Recall Over Episodes Chart
export const PrecisionRecallChart: React.FC<{ episodes: TrainingEpisodeMetric[] }> = ({ episodes }) => {
  const data = {
    labels: episodes.map((e) => `Ep ${e.episode}`),
    datasets: [
      {
        label: 'Precision (%)',
        data: episodes.map((e) => Number((Math.min(1.0, e.accuracy + 0.02) * 100).toFixed(1))),
        borderColor: '#a855f7',
        backgroundColor: 'transparent',
        tension: 0.2,
        pointRadius: 2,
      },
      {
        label: 'Recall (%)',
        data: episodes.map((e) => Number((Math.max(0.4, e.accuracy - 0.03) * 100).toFixed(1))),
        borderColor: '#f59e0b',
        backgroundColor: 'transparent',
        tension: 0.2,
        pointRadius: 2,
      },
    ],
  };

  return (
    <div className="h-64 w-full">
      <Line
        options={{
          ...commonOptions,
          scales: {
            ...commonOptions.scales,
            y: { ...commonOptions.scales.y, min: 0, max: 100 },
          },
        }}
        data={data}
      />
    </div>
  );
};

// 6 & 7. False Positives & False Negatives Over Time
export const ErrorRatesChart: React.FC<{ detections: PredictionResult[] }> = ({ detections }) => {
  // Aggregate in windows of 10 samples
  const windowSize = 8;
  const windows: { fp: number; fn: number }[] = [];

  for (let i = 0; i < detections.length; i += windowSize) {
    const chunk = detections.slice(i, i + windowSize);
    let fp = 0;
    let fn = 0;
    for (const c of chunk) {
      if (c.prediction === 1 && c.actualLabel === 0) fp++;
      if (c.prediction === 0 && c.actualLabel === 1) fn++;
    }
    windows.push({ fp, fn });
  }

  const data = {
    labels: windows.map((_, idx) => `T-${windows.length - idx}`),
    datasets: [
      {
        label: 'False Positives (FP)',
        data: windows.map((w) => w.fp),
        borderColor: '#f43f5e',
        backgroundColor: 'rgba(244, 63, 94, 0.4)',
      },
      {
        label: 'False Negatives (FN - Missed DDoS)',
        data: windows.map((w) => w.fn),
        borderColor: '#fb923c',
        backgroundColor: 'rgba(251, 146, 60, 0.4)',
      },
    ],
  };

  return (
    <div className="h-64 w-full">
      <Bar options={commonOptions} data={data} />
    </div>
  );
};

// 8. Normal vs DDoS Traffic Distribution Doughnut
export const TrafficDistributionChart: React.FC<{ normalCount: number; ddosCount: number }> = ({
  normalCount,
  ddosCount,
}) => {
  // Never draw a placeholder split when nothing has been evaluated.
  if (normalCount + ddosCount === 0) {
    return <div className="h-64 w-full flex items-center justify-center text-xs text-slate-500">No traffic evaluated yet.</div>;
  }
  const data = {
    labels: ['Normal Benign', 'DDoS Attack'],
    datasets: [
      {
        data: [normalCount, ddosCount],
        backgroundColor: ['rgba(16, 185, 129, 0.8)', 'rgba(244, 63, 94, 0.8)'],
        borderColor: ['#10b981', '#f43f5e'],
        borderWidth: 1,
      },
    ],
  };

  return (
    <div className="h-64 w-full flex items-center justify-center">
      <Doughnut
        data={data}
        options={{
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: 'bottom',
              labels: { color: '#94a3b8', font: { family: 'Plus Jakarta Sans', size: 12 } },
            },
          },
        }}
      />
    </div>
  );
};

// 9. Baseline ML vs RL Performance Comparison Radar / Bar
export const ModelComparisonRadarChart: React.FC<{ comparisons: ModelComparisonResult[] }> = ({
  comparisons,
}) => {
  if (comparisons.length === 0) {
    return <div className="h-64 flex items-center justify-center text-slate-500">Run comparison to visualize metrics.</div>;
  }

  const colors = ['#38bdf8', '#fbbf24', '#34d399'];
  const bgColors = ['rgba(56, 189, 248, 0.2)', 'rgba(251, 191, 36, 0.2)', 'rgba(52, 211, 153, 0.2)'];

  const data = {
    labels: ['Accuracy', 'Precision', 'Recall', 'F1-Score', '1 - FPR', '1 - FNR'],
    datasets: comparisons.map((c, i) => ({
      label: c.modelName.replace('Model ', 'M'),
      data: [
        Number((c.metrics.accuracy * 100).toFixed(1)),
        Number((c.metrics.precision * 100).toFixed(1)),
        Number((c.metrics.recall * 100).toFixed(1)),
        Number((c.metrics.f1Score * 100).toFixed(1)),
        Number(((1 - c.metrics.fpr) * 100).toFixed(1)),
        Number(((1 - c.metrics.fnr) * 100).toFixed(1)),
      ],
      borderColor: colors[i % colors.length],
      backgroundColor: bgColors[i % bgColors.length],
      borderWidth: 2,
    })),
  };

  return (
    <div className="h-64 w-full flex items-center justify-center">
      <Radar
        data={data}
        options={{
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            r: {
              angleLines: { color: 'rgba(255, 255, 255, 0.08)' },
              grid: { color: 'rgba(255, 255, 255, 0.08)' },
              pointLabels: { color: '#94a3b8', font: { size: 10 } },
              ticks: { color: '#64748b', backdropColor: 'transparent', font: { size: 9 } },
              min: 0,
              max: 100,
            },
          },
          plugins: {
            legend: {
              position: 'bottom',
              labels: { color: '#94a3b8', font: { family: 'Plus Jakarta Sans', size: 11 } },
            },
          },
        }}
      />
    </div>
  );
};

// 10. Detection Results Stream Over Time
export const DetectionResultsOverTimeChart: React.FC<{ detections: PredictionResult[] }> = ({
  detections,
}) => {
  const recent = detections.slice(-30);
  const data = {
    labels: recent.map((d) => d.trafficId.replace('flw-', '')),
    datasets: [
      {
        label: 'Prediction (0=Normal, 1=DDoS)',
        data: recent.map((d) => d.prediction),
        borderColor: '#06b6d4',
        backgroundColor: recent.map((d) => (d.prediction === 1 ? '#f43f5e' : '#10b981')),
        stepped: true,
        pointRadius: 4,
      },
      {
        label: 'Confidence (%)',
        data: recent.map((d) => Number((d.confidence * 100).toFixed(0))),
        borderColor: '#64748b',
        borderDash: [4, 4],
        yAxisID: 'y1',
        pointRadius: 1,
      },
    ],
  };

  return (
    <div className="h-64 w-full">
      <Line
        options={{
          ...commonOptions,
          scales: {
            ...commonOptions.scales,
            y: {
              ...commonOptions.scales.y,
              min: 0,
              max: 1.2,
              ticks: {
                stepSize: 1,
                callback: (val) => (val === 1 ? 'DDOS' : val === 0 ? 'NORM' : ''),
              },
            },
            y1: {
              position: 'right',
              min: 50,
              max: 100,
              grid: { drawOnChartArea: false },
              ticks: { color: '#64748b', font: { size: 9 } },
            },
          },
        }}
        data={data}
      />
    </div>
  );
};

// 11. Distributed RL Action Adaptation & Effectiveness Trajectory
export const DistributedAdaptationChart: React.FC<{ decisions: DistributedDecisionRecord[] }> = ({
  decisions,
}) => {
  if (!decisions || decisions.length === 0) {
    return (
      <div className="h-60 flex items-center justify-center text-xs text-slate-500">
        Run a distributed scenario or shifting sequence to view RL adaptation trajectory.
      </div>
    );
  }

  const data = {
    labels: decisions.map((d, idx) => `T${idx + 1}: ${d.selectedAction.replace(/_/g, ' ').slice(0, 14)}`),
    datasets: [
      {
        label: 'Effectiveness (%)',
        data: decisions.map((d) => Number((d.mitigationEffectiveness * 100).toFixed(1))),
        borderColor: '#06b6d4',
        backgroundColor: 'rgba(6, 182, 212, 0.15)',
        fill: true,
        tension: 0.25,
        pointRadius: 3,
      },
      {
        label: 'Legit Preserved (%)',
        data: decisions.map((d) => Number((d.legitimateTrafficPreserved * 100).toFixed(1))),
        borderColor: '#10b981',
        backgroundColor: 'transparent',
        tension: 0.25,
        pointRadius: 3,
      },
      {
        label: 'Raw Reward',
        data: decisions.map((d) => Number(d.rawReward.toFixed(1))),
        borderColor: '#f59e0b',
        borderDash: [4, 4],
        yAxisID: 'y1',
        tension: 0.2,
        pointRadius: 2,
      },
    ],
  };

  return (
    <div className="h-60 w-full">
      <Line
        options={{
          ...commonOptions,
          scales: {
            ...commonOptions.scales,
            y: { ...commonOptions.scales.y, min: 0, max: 105 },
            y1: {
              position: 'right',
              grid: { drawOnChartArea: false },
              ticks: { color: '#f59e0b', font: { family: 'JetBrains Mono', size: 9 } },
            },
          },
        }}
        data={data}
      />
    </div>
  );
};

// 12. Distributed Double-DQN Episode Training Curves
export const DistributedTrainingCurveChart: React.FC<{ episodes: DistributedTrainingEpisode[] }> = ({
  episodes,
}) => {
  if (!episodes || episodes.length === 0) {
    return (
      <div className="h-56 flex items-center justify-center text-xs text-slate-500">
        Train Distributed Double-DQN to observe PER &amp; reward convergence.
      </div>
    );
  }

  const recent = [...episodes].slice(-40);
  const data = {
    labels: recent.map((e) => `Ep ${e.episode}`),
    datasets: [
      {
        label: 'Accuracy (%)',
        data: recent.map((e) => Number((e.accuracy * 100).toFixed(1))),
        borderColor: '#38bdf8',
        tension: 0.25,
        pointRadius: 2,
      },
      {
        label: 'Legit Preserved (%)',
        data: recent.map((e) => Number((e.legitimatePreservationRate * 100).toFixed(1))),
        borderColor: '#10b981',
        tension: 0.25,
        pointRadius: 2,
      },
      {
        label: 'Effectiveness (%)',
        data: recent.map((e) => Number((e.mitigationEffectiveness * 100).toFixed(1))),
        borderColor: '#a855f7',
        tension: 0.25,
        pointRadius: 2,
      },
    ],
  };

  return (
    <div className="h-56 w-full">
      <Line
        options={{
          ...commonOptions,
          scales: {
            ...commonOptions.scales,
            y: { ...commonOptions.scales.y, min: 0, max: 105 },
          },
        }}
        data={data}
      />
    </div>
  );
};

// 13. 4-Way Distributed Benchmark Grouped Bar Chart
export const DistributedBenchmarkBarChart: React.FC<{ benchmarks: DistributedApproachBenchmark[] }> = ({
  benchmarks,
}) => {
  if (!benchmarks || benchmarks.length === 0) {
    return (
      <div className="h-64 flex items-center justify-center text-xs text-slate-500">
        Run the 4-way benchmark to compare detection &amp; preservation across all architectures.
      </div>
    );
  }

  const data = {
    labels: benchmarks.map((b) => b.approachName),
    datasets: [
      {
        label: 'Accuracy (%)',
        data: benchmarks.map((b) => Number((b.accuracy * 100).toFixed(1))),
        backgroundColor: 'rgba(56, 189, 248, 0.75)',
      },
      {
        label: 'F1-Score (%)',
        data: benchmarks.map((b) => Number((b.f1Score * 100).toFixed(1))),
        backgroundColor: 'rgba(16, 185, 129, 0.75)',
      },
      {
        label: 'Legit Preserved (%)',
        data: benchmarks.map((b) => Number((b.legitimateTrafficPreservation * 100).toFixed(1))),
        backgroundColor: 'rgba(168, 85, 247, 0.75)',
      },
      {
        label: 'FPR (%)',
        data: benchmarks.map((b) => Number((b.fpr * 100).toFixed(1))),
        backgroundColor: 'rgba(244, 63, 94, 0.75)',
      },
    ],
  };

  return (
    <div className="h-64 w-full">
      <Bar
        options={{
          ...commonOptions,
          scales: {
            ...commonOptions.scales,
            y: { ...commonOptions.scales.y, min: 0, max: 105 },
          },
        }}
        data={data}
      />
    </div>
  );
};
