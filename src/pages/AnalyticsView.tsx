import React, { useEffect, useState } from 'react';
import { BarChart3, ShieldCheck, Activity, Cpu } from 'lucide-react';
import { StatCard } from '../components/StatCard.tsx';
import {
  RewardPerEpisodeChart,
  CumulativeRewardChart,
  AccuracyOverEpisodesChart,
  PrecisionRecallChart,
  ErrorRatesChart,
  DetectionResultsOverTimeChart,
} from '../components/charts/AnalyticsCharts.tsx';
import { TrainingEpisodeMetric, PredictionResult, DefenseResponseAction } from '../ml/types.ts';

interface AnalyticsViewProps {
  episodes: TrainingEpisodeMetric[];
  detections: PredictionResult[];
  stats: {
    totalTraffic: number;
    totalNormal: number;
    totalDDoS: number;
    accuracy: number;
    cumulativeReward: number;
  };
}

export const AnalyticsView: React.FC<AnalyticsViewProps> = ({
  episodes,
  detections,
  stats,
}) => {
  const [learningState, setLearningState] = useState<any>(null);

  useEffect(() => {
    fetch('/api/learning')
      .then((r) => r.json())
      .then((d) => setLearningState(d))
      .catch(() => {});
  }, [episodes.length, detections.length]);

  const actions: DefenseResponseAction[] = [
    'MONITOR',
    'ALERT',
    'RATE_LIMIT',
    'TEMPORARY_BLOCK',
    'ESCALATE_FOR_APPROVAL',
  ];

  const actionCounts: Record<string, number> = {};
  for (const a of actions) actionCounts[a] = 0;
  for (const d of detections) {
    const act = d.recommendedResponse || d.firewallAction || 'MONITOR';
    actionCounts[act] = (actionCounts[act] || 0) + 1;
  }

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white tracking-tight flex items-center gap-2">
            <BarChart3 className="w-5 h-5 text-cyan-400" />
            <span>Reinforcement Learning &amp; Adaptive Defense Analytics</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Tracks 21-feature Double-DQN state-action convergence, adaptive FP/FN reward shaping, and 5-tier defense response selection.
          </p>
        </div>
        <div className="text-xs font-mono text-cyan-300 bg-slate-950 border border-slate-800 px-3 py-1.5 rounded-lg">
          Version: {learningState?.currentModelVersion || 'v0.0.0'}
        </div>
      </div>

      {/* RL KPI Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Learning Episodes"
          value={episodes.length}
          subtitle={`Total steps: ${learningState?.dqnAdaptive?.stepCount ?? 0}`}
          accent="cyan"
          icon={<Cpu className="w-4 h-4" />}
        />
        <StatCard
          title="Cumulative Reward"
          value={stats.cumulativeReward >= 0 ? `+${stats.cumulativeReward.toFixed(1)}` : stats.cumulativeReward.toFixed(1)}
          subtitle={`Replay buffer: ${learningState?.dqnAdaptive?.replayBufferSize ?? 0}`}
          accent="emerald"
          icon={<Activity className="w-4 h-4" />}
        />
        <StatCard
          title="Active FN Penalty"
          value={learningState?.telemetry?.activePenaltyFN ?? -15}
          subtitle={`Recent FNR: ${((learningState?.telemetry?.recentFNR ?? 0) * 100).toFixed(1)}%`}
          accent="rose"
          icon={<ShieldCheck className="w-4 h-4" />}
        />
        <StatCard
          title="Active FP Penalty"
          value={learningState?.telemetry?.activePenaltyFP ?? -5}
          subtitle={`Recent FPR: ${((learningState?.telemetry?.recentFPR ?? 0) * 100).toFixed(1)}%`}
          accent="amber"
        />
      </div>

      {/* 5-Action Defense Policy Distribution */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          5-Action RL Defense Policy Distribution (Recent Window)
        </h2>
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs font-mono tabular-nums">
          {actions.map((act) => (
            <div key={act} className="p-3 bg-slate-950 rounded border border-slate-800">
              <div className="text-[10px] text-slate-400 truncate">{act}</div>
              <div className="text-xl font-bold text-cyan-300 mt-1">{actionCounts[act] || 0}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Convergence & Error Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
            Reward per Episode
          </h2>
          <RewardPerEpisodeChart episodes={episodes} />
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
            Cumulative Reward Trajectory
          </h2>
          <CumulativeRewardChart episodes={episodes} />
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
            Episode Detection Accuracy
          </h2>
          <AccuracyOverEpisodesChart episodes={episodes} />
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
            Precision &amp; Recall Curves
          </h2>
          <PrecisionRecallChart episodes={episodes} />
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
            False Positives vs False Negatives
          </h2>
          <ErrorRatesChart detections={detections} />
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
            Recent Step Decisions &amp; Confidence
          </h2>
          <DetectionResultsOverTimeChart detections={detections} />
        </div>
      </div>

      {/* Adaptive Reward Tuning Log */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-2">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          Bounded Adaptive Penalty Tuning Log
        </h2>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 max-h-44 overflow-y-auto font-mono text-xs space-y-1">
          {!learningState?.adjustmentLog || learningState.adjustmentLog.length === 0 ? (
            <div className="text-slate-500">No penalty boundary adjustments triggered yet.</div>
          ) : (
            learningState.adjustmentLog.map((entry: string, i: number) => (
              <div key={i} className="text-cyan-300">{entry}</div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
