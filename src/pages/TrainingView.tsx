import React, { useEffect, useState } from 'react';
import {
  Cpu,
  Play,
  RotateCcw,
  CheckCircle2,
  AlertTriangle,
  Database,
} from 'lucide-react';
import { StatCard } from '../components/StatCard.tsx';
import {
  RewardPerEpisodeChart,
  CumulativeRewardChart,
  AccuracyOverEpisodesChart,
  PrecisionRecallChart,
} from '../components/charts/AnalyticsCharts.tsx';
import {
  DatasetDescriptor,
  TrainingEpisodeMetric,
  TrainingJobStatus,
} from '../ml/types.ts';

interface TrainingViewProps {
  trainingEpisodes: TrainingEpisodeMetric[];
  datasetInfo: any;
  modelStatus: any;
  onTrainingCompleted: () => Promise<void>;
  onResetModel: () => void;
}

export const TrainingView: React.FC<TrainingViewProps> = ({
  trainingEpisodes,
  datasetInfo,
  modelStatus,
  onTrainingCompleted,
  onResetModel,
}) => {
  const readyDatasets: DatasetDescriptor[] = (datasetInfo?.datasets || []).filter(
    (d: DatasetDescriptor) => d.status === 'READY' && d.recordCount > 0
  );

  const [selectedDatasetId, setSelectedDatasetId] = useState<string>(
    datasetInfo?.activeDatasetId || readyDatasets[0]?.id || 'tsd-ddos-2026-detection-train'
  );
  const [modelType, setModelType] = useState<'ALL' | 'RANDOM_FOREST' | 'DQN_ADAPTIVE' | 'DQN_STANDARD'>('ALL');
  const [episodes, setEpisodes] = useState(25);
  const [stepsPerEpisode, setStepsPerEpisode] = useState(80);
  const [activeJob, setActiveJob] = useState<TrainingJobStatus | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (datasetInfo?.activeDatasetId && !activeJob) {
      setSelectedDatasetId(datasetInfo.activeDatasetId);
    }
  }, [datasetInfo?.activeDatasetId]);

  useEffect(() => {
    if (!activeJob || (activeJob.status !== 'RUNNING' && activeJob.status !== 'QUEUED')) {
      return;
    }

    const timer = setInterval(async () => {
      try {
        const res = await fetch(`/api/train/jobs/${activeJob.jobId}`);
        if (!res.ok) return;
        const updated: TrainingJobStatus = await res.json();
        setActiveJob(updated);
        if (updated.status === 'COMPLETED' || updated.status === 'ROLLED_BACK') {
          await onTrainingCompleted();
        }
      } catch {}
    }, 600);

    return () => clearInterval(timer);
  }, [activeJob?.jobId, activeJob?.status]);

  const handleLaunchTrainingJob = async () => {
    setErrorMsg(null);
    try {
      const res = await fetch('/api/train/job', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          modelType,
          datasetId: selectedDatasetId,
          episodes,
          stepsPerEpisode,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || 'Failed to launch training job.');
        return;
      }
      setActiveJob(data);
    } catch (err: any) {
      setErrorMsg(err?.message || 'Network error launching training job.');
    }
  };

  const isJobRunning = activeJob?.status === 'RUNNING' || activeJob?.status === 'QUEUED';
  const latestEp = trainingEpisodes[trainingEpisodes.length - 1];
  const resultVer = activeJob?.resultVersion;

  return (
    <div className="space-y-6">
      {/* Header & Configuration */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div>
            <h1 className="text-base font-bold text-white tracking-tight flex items-center gap-2">
              <Cpu className="w-5 h-5 text-cyan-400" />
              <span>AI &amp; Reinforcement Learning Training Console</span>
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              Train 21-feature Random Forest and 5-action Double-DQN models on chronological splits with automatic regression rollback protection.
            </p>
          </div>

          <button
            onClick={onResetModel}
            className="flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-400 hover:text-rose-400 bg-slate-950 hover:bg-slate-900 border border-slate-800 rounded-lg transition-colors"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset Telemetry</span>
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-5 gap-4 mt-4">
          <div className="md:col-span-2">
            <label className="text-xs text-slate-400 font-medium block mb-1.5 flex items-center gap-1.5">
              <Database className="w-3.5 h-3.5 text-cyan-400" />
              Training Dataset (TSD-DDoS 2026 / Orion 2026)
            </label>
            <select
              value={selectedDatasetId}
              onChange={(e) => setSelectedDatasetId(e.target.value)}
              disabled={isJobRunning}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 font-mono"
            >
              {readyDatasets.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.datasetSource}: {d.fileName} ({d.recordCount.toLocaleString()} rows)
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="text-xs text-slate-400 font-medium block mb-1.5">Model Pipeline</label>
            <select
              value={modelType}
              onChange={(e) => setModelType(e.target.value as any)}
              disabled={isJobRunning}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 font-mono"
            >
              <option value="ALL">Train All (RF + Std DQN + Adaptive DQN)</option>
              <option value="RANDOM_FOREST">Random Forest Classifier</option>
              <option value="DQN_ADAPTIVE">Adaptive DQN (5 Actions)</option>
              <option value="DQN_STANDARD">Standard DQN (Static Reward)</option>
            </select>
          </div>

          <div>
            <label className="text-xs text-slate-400 font-medium block mb-1.5">Episodes / Steps</label>
            <div className="grid grid-cols-2 gap-2">
              <input
                type="number"
                min={5}
                max={200}
                value={episodes}
                onChange={(e) => setEpisodes(Math.max(5, parseInt(e.target.value) || 5))}
                disabled={isJobRunning || modelType === 'RANDOM_FOREST'}
                className="w-full px-2.5 py-2 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 font-mono"
                title="Episodes"
              />
              <input
                type="number"
                min={20}
                max={300}
                value={stepsPerEpisode}
                onChange={(e) => setStepsPerEpisode(Math.max(20, parseInt(e.target.value) || 20))}
                disabled={isJobRunning || modelType === 'RANDOM_FOREST'}
                className="w-full px-2.5 py-2 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 font-mono"
                title="Steps per Episode"
              />
            </div>
          </div>

          <div className="flex items-end">
            <button
              onClick={handleLaunchTrainingJob}
              disabled={isJobRunning || readyDatasets.length === 0}
              className="w-full py-2 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs rounded-lg transition-colors flex items-center justify-center gap-2"
            >
              {isJobRunning ? (
                <>
                  <span className="animate-spin h-3.5 w-3.5 border-2 border-slate-950 border-t-transparent rounded-full" />
                  <span>Training ({activeJob?.progressPct || 0}%)</span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>START TRAINING JOB</span>
                </>
              )}
            </button>
          </div>
        </div>

        {/* Job Progress / Outcome */}
        {activeJob && (
          <div className="mt-4 p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
              <div className="flex items-center gap-2">
                {activeJob.status === 'COMPLETED' && <CheckCircle2 className="w-4 h-4 text-emerald-400" />}
                {activeJob.status === 'ROLLED_BACK' && <AlertTriangle className="w-4 h-4 text-amber-400" />}
                {activeJob.status === 'FAILED' && <AlertTriangle className="w-4 h-4 text-rose-400" />}
                <span className="text-slate-200 font-semibold">{activeJob.jobId}</span>
                <span className="text-cyan-400">[{activeJob.status}]</span>
              </div>
              <span className="text-slate-400">{activeJob.progressPct}%</span>
            </div>

            <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
              <div
                className={`h-full transition-all duration-300 ${
                  activeJob.status === 'ROLLED_BACK'
                    ? 'bg-amber-400'
                    : activeJob.status === 'FAILED'
                    ? 'bg-rose-500'
                    : 'bg-cyan-400'
                }`}
                style={{ width: `${activeJob.progressPct}%` }}
              />
            </div>

            <div className="text-xs text-slate-300">{activeJob.message}</div>

            {resultVer && (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2 border-t border-slate-800 text-xs font-mono tabular-nums">
                <div className="p-2.5 bg-slate-900 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500 uppercase">Train Split ({resultVer.trainSamples})</div>
                  <div className="text-slate-200 mt-0.5">
                    Acc {(resultVer.trainMetrics.accuracy * 100).toFixed(2)}% · F1 {(resultVer.trainMetrics.f1Score * 100).toFixed(2)}%
                  </div>
                </div>
                <div className="p-2.5 bg-slate-900 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500 uppercase">Validation Split ({resultVer.valSamples})</div>
                  <div className="text-amber-300 mt-0.5">
                    Acc {(resultVer.valMetrics.accuracy * 100).toFixed(2)}% · F1 {(resultVer.valMetrics.f1Score * 100).toFixed(2)}%
                  </div>
                </div>
                <div className="p-2.5 bg-slate-900 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500 uppercase">Held-Out Test ({resultVer.testSamples})</div>
                  <div className="text-emerald-400 mt-0.5">
                    Acc {(resultVer.testMetrics.accuracy * 100).toFixed(2)}% · FPR {(resultVer.testMetrics.fpr * 100).toFixed(2)}%
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {errorMsg && (
          <div className="mt-3 p-3 rounded-lg bg-rose-950/60 border border-rose-500/40 text-xs text-rose-300">
            {errorMsg}
          </div>
        )}
      </div>

      {/* Model Readiness Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3.5">
        <StatCard
          title="Random Forest Status"
          value={modelStatus?.randomForest?.trained ? 'TRAINED' : 'UNTRAINED'}
          subtitle={`${modelStatus?.randomForest?.numTrees || 25} trees · 21 features`}
          accent={modelStatus?.randomForest?.trained ? 'emerald' : 'amber'}
        />
        <StatCard
          title="Adaptive DQN Status"
          value={modelStatus?.dqnAdaptive?.trained ? 'TRAINED' : 'UNTRAINED'}
          subtitle={`Buffer: ${modelStatus?.dqnAdaptive?.replayBufferSize ?? 0} transitions`}
          accent={modelStatus?.dqnAdaptive?.trained ? 'cyan' : 'amber'}
        />
        <StatCard
          title="Exploration Rate (ε)"
          value={(modelStatus?.dqnAdaptive?.epsilon ?? latestEp?.epsilon ?? 1.0).toFixed(3)}
          subtitle={`${trainingEpisodes.length} recorded episodes`}
          accent="blue"
        />
        <StatCard
          title="Latest Episode Accuracy"
          value={latestEp ? `${(latestEp.accuracy * 100).toFixed(1)}%` : 'No Episodes'}
          subtitle={latestEp ? `Reward: ${latestEp.totalReward.toFixed(1)}` : 'Run DQN training'}
          accent="emerald"
        />
      </div>

      {/* Visual Convergence Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Episode Reward Convergence
            </h2>
            <span className="text-xs text-slate-500 font-mono">Reward / Episode</span>
          </div>
          <RewardPerEpisodeChart episodes={trainingEpisodes} />
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Cumulative Reward Growth
            </h2>
            <span className="text-xs text-slate-500 font-mono">Total sum</span>
          </div>
          <CumulativeRewardChart episodes={trainingEpisodes} />
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Detection Accuracy Over Episodes
            </h2>
            <span className="text-xs text-slate-500 font-mono">Training episode %</span>
          </div>
          <AccuracyOverEpisodesChart episodes={trainingEpisodes} />
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Precision &amp; Recall Trajectory
            </h2>
            <span className="text-xs text-slate-500 font-mono">Tradeoff curve</span>
          </div>
          <PrecisionRecallChart episodes={trainingEpisodes} />
        </div>
      </div>
    </div>
  );
};
