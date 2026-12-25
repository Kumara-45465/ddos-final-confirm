import React, { useEffect, useState } from 'react';
import {
  GitCompare,
  Play,
  RotateCcw,
  CheckCircle2,
  AlertTriangle,
  History,
} from 'lucide-react';
import { ModelComparisonRadarChart, DistributedBenchmarkBarChart } from '../components/charts/AnalyticsCharts.tsx';
import { DistributedApproachBenchmark, ModelComparisonResult, ModelVersionRecord } from '../ml/types.ts';

interface ComparisonViewProps {
  comparisons: ModelComparisonResult[];
  isRunningComparison: boolean;
  onRunComparison: () => Promise<void>;
  onRequireAdmin?: () => void;
}

export const ComparisonView: React.FC<ComparisonViewProps> = ({
  comparisons,
  isRunningComparison,
  onRunComparison,
  onRequireAdmin,
}) => {
  const [versions, setVersions] = useState<ModelVersionRecord[]>([]);
  const [selectedVersionId, setSelectedVersionId] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [distributedBenchmarks, setDistributedBenchmarks] = useState<DistributedApproachBenchmark[]>([]);
  const [benchBusy, setBenchBusy] = useState(false);

  const loadVersions = async () => {
    try {
      const [verRes, drlRes] = await Promise.all([
        fetch('/api/models/versions'),
        fetch('/api/distributed-rl/status'),
      ]);
      if (verRes.ok) {
        const data = await verRes.json();
        const list: ModelVersionRecord[] = data.versions || [];
        setVersions(list);
        if (list.length > 0 && !selectedVersionId) {
          const active = list.find((v) => v.isActive) || list[0];
          setSelectedVersionId(active.versionId);
        }
      }
      if (drlRes.ok) {
        const drl = await drlRes.json();
        if (Array.isArray(drl?.latestBenchmark) && drl.latestBenchmark.length > 0) {
          setDistributedBenchmarks(drl.latestBenchmark);
        }
      }
    } catch {}
  };

  useEffect(() => {
    loadVersions();
  }, [comparisons.length]);

  const handleRunDistributedBenchmark = async () => {
    setBenchBusy(true);
    try {
      const res = await fetch('/api/distributed-rl/benchmark', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ windowsPerScenario: 6 }),
      });
      const data = await res.json();
      if (data?.results) {
        setDistributedBenchmarks(data.results);
      } else if (data?.error) {
        setStatusMsg({ type: 'error', text: data.error });
      }
    } finally {
      setBenchBusy(false);
    }
  };

  const handleRollback = async (versionId: string) => {
    setStatusMsg(null);
    try {
      const res = await fetch('/api/models/rollback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ versionId }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setStatusMsg({ type: 'error', text: data.error || 'Administrator login required to roll back model versions.' });
        return;
      }
      if (!res.ok) {
        setStatusMsg({ type: 'error', text: data.error || 'Rollback failed.' });
        return;
      }
      setStatusMsg({ type: 'success', text: data.message });
      await loadVersions();
    } catch (err: any) {
      setStatusMsg({ type: 'error', text: err?.message || 'Rollback error.' });
    }
  };

  const inspectedVersion = versions.find((v) => v.versionId === selectedVersionId) || versions.find((v) => v.isActive) || versions[0] || null;
  const cm = inspectedVersion?.testMetrics?.confusionMatrix || (inspectedVersion ? {
    tp: inspectedVersion.testMetrics.tp,
    tn: inspectedVersion.testMetrics.tn,
    fp: inspectedVersion.testMetrics.fp,
    fn: inspectedVersion.testMetrics.fn,
  } : null);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white tracking-tight flex items-center gap-2">
            <GitCompare className="w-5 h-5 text-cyan-400" />
            <span>Model Performance, Split Evaluation &amp; Version Registry</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Distinguishes Training, Validation, and Held-Out Test evaluation metrics with confusion matrices and safe version rollback.
          </p>
        </div>

        <button
          onClick={async () => {
            await onRunComparison();
            await loadVersions();
          }}
          disabled={isRunningComparison}
          className="flex items-center gap-2 px-4 py-2 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs rounded-lg transition-colors whitespace-nowrap"
        >
          {isRunningComparison ? (
            <>
              <span className="animate-spin h-3.5 w-3.5 border-2 border-slate-950 border-t-transparent rounded-full" />
              <span>Evaluating Test Split...</span>
            </>
          ) : (
            <>
              <Play className="w-3.5 h-3.5 fill-current" />
              <span>RUN HELD-OUT EVALUATION</span>
            </>
          )}
        </button>
      </div>

      {statusMsg && (
        <div
          className={`p-3 rounded-lg border text-xs flex items-center gap-2 ${
            statusMsg.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
              : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
          }`}
        >
          {statusMsg.type === 'success' ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertTriangle className="w-4 h-4 shrink-0" />}
          <span>{statusMsg.text}</span>
        </div>
      )}

      {/* Selected Model Version: Train vs Val vs Test + Confusion Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Train vs Validation vs Test Split Breakdown
              {inspectedVersion ? ` (${inspectedVersion.modelType} ${inspectedVersion.versionTag})` : ''}
            </h2>
            {inspectedVersion && (
              <span className="text-[11px] font-mono text-cyan-400">
                Train Time: {inspectedVersion.trainingTimeMs} ms
              </span>
            )}
          </div>

          {!inspectedVersion ? (
            <div className="p-8 text-center text-xs text-slate-500">
              No trained model versions recorded yet. Launch a training job from Model Training first.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono tabular-nums">
                <thead>
                  <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 text-[11px] uppercase">
                    <th className="py-2.5 px-4">Evaluation Split</th>
                    <th className="py-2.5 px-4 text-right">Samples</th>
                    <th className="py-2.5 px-4 text-right">Accuracy</th>
                    <th className="py-2.5 px-4 text-right">Precision</th>
                    <th className="py-2.5 px-4 text-right">Recall</th>
                    <th className="py-2.5 px-4 text-right">F1-Score</th>
                    <th className="py-2.5 px-4 text-right">FPR</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {[
                    { name: 'Training Split', samples: inspectedVersion.trainSamples, m: inspectedVersion.trainMetrics },
                    { name: 'Validation Split', samples: inspectedVersion.valSamples, m: inspectedVersion.valMetrics },
                    { name: 'Held-Out Test Split', samples: inspectedVersion.testSamples, m: inspectedVersion.testMetrics },
                  ].map((row) => (
                    <tr key={row.name} className="hover:bg-slate-800/40">
                      <td className="py-2.5 px-4 font-sans font-semibold text-slate-200">{row.name}</td>
                      <td className="py-2.5 px-4 text-right text-slate-400">{row.samples.toLocaleString()}</td>
                      <td className="py-2.5 px-4 text-right text-white font-bold">{(row.m.accuracy * 100).toFixed(2)}%</td>
                      <td className="py-2.5 px-4 text-right text-slate-300">{(row.m.precision * 100).toFixed(2)}%</td>
                      <td className="py-2.5 px-4 text-right text-slate-300">{(row.m.recall * 100).toFixed(2)}%</td>
                      <td className="py-2.5 px-4 text-right text-cyan-400 font-bold">{(row.m.f1Score * 100).toFixed(2)}%</td>
                      <td className="py-2.5 px-4 text-right text-amber-400">{(row.m.fpr * 100).toFixed(2)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Confusion Matrix */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Test Set Confusion Matrix
          </h2>
          {!cm ? (
            <div className="py-10 text-center text-xs text-slate-500">Train a model to inspect TP / TN / FP / FN.</div>
          ) : (
            <div className="grid grid-cols-2 gap-3 text-xs font-mono tabular-nums">
              <div className="p-3 bg-emerald-950/40 border border-emerald-500/30 rounded-lg text-center">
                <div className="text-[10px] text-emerald-400 uppercase">True Positive (TP)</div>
                <div className="text-xl font-bold text-white mt-1">{cm.tp}</div>
                <div className="text-[10px] text-slate-400">DDoS caught</div>
              </div>
              <div className="p-3 bg-amber-950/30 border border-amber-500/30 rounded-lg text-center">
                <div className="text-[10px] text-amber-400 uppercase">False Positive (FP)</div>
                <div className="text-xl font-bold text-white mt-1">{cm.fp}</div>
                <div className="text-[10px] text-slate-400">Benign flagged</div>
              </div>
              <div className="p-3 bg-rose-950/40 border border-rose-500/30 rounded-lg text-center">
                <div className="text-[10px] text-rose-400 uppercase">False Negative (FN)</div>
                <div className="text-xl font-bold text-white mt-1">{cm.fn}</div>
                <div className="text-[10px] text-slate-400">Attack missed</div>
              </div>
              <div className="p-3 bg-cyan-950/30 border border-cyan-500/30 rounded-lg text-center">
                <div className="text-[10px] text-cyan-400 uppercase">True Negative (TN)</div>
                <div className="text-xl font-bold text-white mt-1">{cm.tn}</div>
                <div className="text-[10px] text-slate-400">Benign passed</div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Head-to-Head Model Comparison Table & Radar */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
          <div className="p-4 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-300">
            Held-Out Test Benchmark (RF vs Standard DQN vs Adaptive DQN)
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono tabular-nums">
              <thead>
                <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 text-[11px] uppercase">
                  <th className="py-2.5 px-3">Model</th>
                  <th className="py-2.5 px-3 text-right">Acc</th>
                  <th className="py-2.5 px-3 text-right">F1</th>
                  <th className="py-2.5 px-3 text-right">FPR</th>
                  <th className="py-2.5 px-3 text-right">Avg Rew</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {comparisons.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-500 font-sans">
                      Click &quot;Run Held-Out Evaluation&quot; to compare trained architectures.
                    </td>
                  </tr>
                ) : (
                  comparisons.map((c) => (
                    <tr key={c.modelType} className="hover:bg-slate-800/30">
                      <td className="py-2.5 px-3 font-sans font-semibold text-white">
                        <div>{c.modelName}</div>
                        <div className="text-[10px] font-mono text-slate-500">
                          {c.isTrained ? `Trained (${c.versionTag || 'active'})` : 'Untrained weights'}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-right text-slate-200">{(c.metrics.accuracy * 100).toFixed(1)}%</td>
                      <td className="py-2.5 px-3 text-right text-cyan-400 font-bold">{(c.metrics.f1Score * 100).toFixed(1)}%</td>
                      <td className="py-2.5 px-3 text-right text-amber-400">{(c.metrics.fpr * 100).toFixed(1)}%</td>
                      <td className="py-2.5 px-3 text-right text-emerald-400">{c.metrics.avgReward.toFixed(2)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
            Multi-Metric Evaluation Radar
          </h2>
          <ModelComparisonRadarChart comparisons={comparisons} />
        </div>
      </div>

      {/* Model Version History & Rollback Controls */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <History className="w-4 h-4 text-cyan-400" />
            <span>Saved Model Versions &amp; Rollback Registry ({versions.length})</span>
          </h2>
          <span className="text-[11px] font-mono text-slate-500">Persisted in SQLite</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono tabular-nums">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 text-[11px] uppercase">
                <th className="py-2.5 px-4">Version</th>
                <th className="py-2.5 px-4">Architecture</th>
                <th className="py-2.5 px-4">Dataset</th>
                <th className="py-2.5 px-4 text-right">Train/Val/Test</th>
                <th className="py-2.5 px-4 text-right">Test Acc</th>
                <th className="py-2.5 px-4 text-right">Test F1</th>
                <th className="py-2.5 px-4">Status / Rollback Note</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {versions.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-slate-500 font-sans">
                    No saved checkpoints yet.
                  </td>
                </tr>
              ) : (
                versions.map((v) => (
                  <tr
                    key={v.versionId}
                    onClick={() => setSelectedVersionId(v.versionId)}
                    className={`cursor-pointer transition-colors ${
                      selectedVersionId === v.versionId ? 'bg-cyan-950/20' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <td className="py-2.5 px-4 font-bold text-cyan-300">{v.versionTag}</td>
                    <td className="py-2.5 px-4 text-slate-200">{v.modelType}</td>
                    <td className="py-2.5 px-4 text-slate-400">{v.datasetSource}</td>
                    <td className="py-2.5 px-4 text-right text-slate-300">
                      {v.trainSamples} / {v.valSamples} / {v.testSamples}
                    </td>
                    <td className="py-2.5 px-4 text-right text-white font-semibold">
                      {(v.testMetrics.accuracy * 100).toFixed(2)}%
                    </td>
                    <td className="py-2.5 px-4 text-right text-emerald-400">
                      {(v.testMetrics.f1Score * 100).toFixed(2)}%
                    </td>
                    <td className="py-2.5 px-4 font-sans text-[11px]">
                      {v.isActive ? (
                        <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-500/40 font-mono">
                          ACTIVE
                        </span>
                      ) : v.rollbackReason ? (
                        <span className="text-amber-300">{v.rollbackReason}</span>
                      ) : (
                        <span className="text-slate-500">Archived</span>
                      )}
                    </td>
                    <td className="py-2.5 px-4 text-right" onClick={(e) => e.stopPropagation()}>
                      {!v.isActive && (
                        <button
                          onClick={() => handleRollback(v.versionId)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-amber-300 border border-amber-500/30 rounded text-[11px]"
                        >
                          <RotateCcw className="w-3 h-3" />
                          Rollback
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* 4-Way Distributed DDoS & IP-Rotation Benchmark */}
      <div className="bg-slate-900/90 border border-cyan-500/30 rounded-lg p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <GitCompare className="w-4 h-4 text-cyan-400" />
              <span>4-Approach Distributed &amp; IP-Rotation Benchmark</span>
              <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-cyan-950 text-cyan-300 border border-cyan-500/40">
                CONTROLLED_SIMULATION
              </span>
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Evaluates Traditional Thresholds, Random Forest, Existing 21-Feat DQN, and Improved 18-Feat Adaptive Double-DQN across all 6 synthetic Scenarios (A–F), separated cleanly from offline dataset metrics above.
            </p>
          </div>
          <button
            onClick={handleRunDistributedBenchmark}
            disabled={benchBusy}
            className="flex items-center gap-2 px-4 py-2 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-bold text-xs rounded-lg"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>{benchBusy ? 'Evaluating 4 Approaches...' : 'Run 4-Way Distributed Benchmark'}</span>
          </button>
        </div>

        <div className="overflow-x-auto bg-slate-950/60 border border-slate-800 rounded-lg">
          <table className="w-full text-left text-xs font-mono tabular-nums">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 text-[10px] uppercase">
                <th className="py-2.5 px-3">Approach</th>
                <th className="py-2.5 px-3 text-right">Acc</th>
                <th className="py-2.5 px-3 text-right">Prec</th>
                <th className="py-2.5 px-3 text-right">Rec</th>
                <th className="py-2.5 px-3 text-right">F1</th>
                <th className="py-2.5 px-3 text-right">FPR</th>
                <th className="py-2.5 px-3 text-right">FNR</th>
                <th className="py-2.5 px-3 text-right">Det / Mit ms</th>
                <th className="py-2.5 px-3 text-right">Legit Preserved</th>
                <th className="py-2.5 px-3 text-right">Effectiveness</th>
                <th className="py-2.5 px-3 text-right">Cum Reward</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {distributedBenchmarks.length === 0 ? (
                <tr>
                  <td colSpan={11} className="py-6 text-center text-slate-500 font-sans">
                    Click &quot;Run 4-Way Distributed Benchmark&quot; to evaluate all 4 detection engines on Scenarios A–F.
                  </td>
                </tr>
              ) : (
                distributedBenchmarks.map((b) => (
                  <tr
                    key={b.approachId}
                    className={
                      b.approachId === 'ADAPTIVE_DOUBLE_DQN'
                        ? 'bg-cyan-950/20 hover:bg-cyan-950/30'
                        : 'hover:bg-slate-800/30'
                    }
                  >
                    <td className="py-2.5 px-3 font-sans font-semibold text-white">{b.approachName}</td>
                    <td className="py-2.5 px-3 text-right text-slate-200">{(b.accuracy * 100).toFixed(1)}%</td>
                    <td className="py-2.5 px-3 text-right text-slate-300">{(b.precision * 100).toFixed(1)}%</td>
                    <td className="py-2.5 px-3 text-right text-slate-300">{(b.recall * 100).toFixed(1)}%</td>
                    <td className="py-2.5 px-3 text-right text-cyan-400 font-bold">{(b.f1Score * 100).toFixed(1)}%</td>
                    <td className="py-2.5 px-3 text-right text-amber-400">{(b.fpr * 100).toFixed(1)}%</td>
                    <td className="py-2.5 px-3 text-right text-rose-400">{(b.fnr * 100).toFixed(1)}%</td>
                    <td className="py-2.5 px-3 text-right text-slate-400">
                      {b.avgDetectionLatencyMs.toFixed(2)}
                    </td>
                    <td className="py-2.5 px-3 text-right text-emerald-400 font-bold">
                      {(b.legitimateTrafficPreservation * 100).toFixed(1)}%
                    </td>
                    <td className="py-2.5 px-3 text-right text-cyan-300">
                      {(b.mitigationEffectiveness * 100).toFixed(1)}%
                    </td>
                    <td className="py-2.5 px-3 text-right text-white">{b.cumulativeReward.toFixed(1)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {distributedBenchmarks.length > 0 && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-4">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
                4-Approach Comparison (Accuracy, F1, Legitimate Traffic Preservation &amp; FPR)
              </h3>
              <DistributedBenchmarkBarChart benchmarks={distributedBenchmarks} />
            </div>

            <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-4 overflow-x-auto">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
                Adaptive Double-DQN Per-Scenario Performance Matrix (A–F)
              </h3>
              <table className="w-full text-left text-[11px] font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-500 uppercase">
                    <th className="py-2 pr-2">Scenario</th>
                    <th className="py-2 px-2 text-right">Acc</th>
                    <th className="py-2 px-2 text-right">Legit</th>
                    <th className="py-2 pl-2">Dominant Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {(
                    distributedBenchmarks.find((b) => b.approachId === 'ADAPTIVE_DOUBLE_DQN')?.scenarioBreakdown ||
                    distributedBenchmarks[0].scenarioBreakdown
                  ).map((sc) => (
                    <tr key={sc.scenarioId}>
                      <td className="py-2 pr-2 font-sans text-slate-200">{sc.scenarioTitle}</td>
                      <td className="py-2 px-2 text-right text-cyan-300 font-bold">
                        {(sc.accuracy * 100).toFixed(0)}%
                      </td>
                      <td className="py-2 px-2 text-right text-emerald-300">
                        {(sc.legitimatePreservation * 100).toFixed(0)}%
                      </td>
                      <td className="py-2 pl-2 text-amber-300">{sc.dominantAction}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
