import React, { useCallback, useEffect, useState } from 'react';
import {
  GitBranch,
  Play,
  Cpu,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Sliders,
  RotateCcw,
  Layers,
  Activity,
  Lock,
} from 'lucide-react';
import { StatCard } from '../components/StatCard.tsx';
import {
  DistributedAdaptationChart,
  DistributedTrainingCurveChart,
} from '../components/charts/AnalyticsCharts.tsx';
import {
  DistributedDecisionRecord,
  DistributedMitigationAction,
  DistributedRewardWeights,
  DistributedScenarioId,
  DistributedStabilityMetrics,
  DistributedTrainingEpisode,
  DistributedWindowTelemetry,
} from '../ml/types.ts';

interface DistributedRLViewProps {
  onRequireAdmin?: () => void;
}

const PROGRESSIVE_ACTIONS: DistributedMitigationAction[] = [
  'ALLOW_TRAFFIC',
  'INCREASE_MONITORING',
  'PER_IP_RATE_LIMIT',
  'SUBNET_RATE_LIMIT',
  'GLOBAL_RATE_LIMIT',
  'TEMP_BLOCK_VERIFIED_SOURCE',
  'CHALLENGE_VERIFICATION',
  'ESCALATE_UPSTREAM',
];

const FEATURE_LABELS_18 = [
  'Global RPS',
  'Unique Source IPs',
  'New IP Arrival Rate',
  'Mean Per-IP RPS',
  'Traffic Volume (BPS)',
  'SYN Packet Ratio',
  'UDP Traffic Ratio',
  'HTTP Req Freq',
  'Failed Conn Ratio',
  'Packet Size Uniformity',
  'Burst Intensity',
  'Historical Attack EMA',
  'Network Load',
  'IP Rotation Velocity',
  'Subnet Diversity',
  'Dest Concentration',
  'Behavioral Similarity',
  'Timing Regularity',
];

export const DistributedRLView: React.FC<DistributedRLViewProps> = ({ onRequireAdmin }) => {
  const [statusData, setStatusData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [trainingBusy, setTrainingBusy] = useState(false);
  const [simBusy, setSimBusy] = useState(false);
  const [episodesInput, setEpisodesInput] = useState(20);
  const [stepsInput, setStepsInput] = useState(12);
  const [selectedScenario, setSelectedScenario] = useState<DistributedScenarioId | 'ALL_ADAPTIVE_SEQUENCE'>(
    'ALL_ADAPTIVE_SEQUENCE'
  );
  const [timeline, setTimeline] = useState<DistributedDecisionRecord[]>([]);
  const [simSummary, setSimSummary] = useState<any>(null);
  const [weightsDraft, setWeightsDraft] = useState<DistributedRewardWeights | null>(null);
  const [manualAction, setManualAction] = useState<DistributedMitigationAction>('CHALLENGE_VERIFICATION');
  const [banner, setBanner] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/distributed-rl/status');
      const data = await res.json();
      if (data && !data.error) {
        setStatusData(data);
        if (data.rewardWeights && !weightsDraft) {
          setWeightsDraft(data.rewardWeights);
        }
        if (Array.isArray(data.recentDecisions) && data.recentDecisions.length > 0 && timeline.length === 0) {
          setTimeline([...data.recentDecisions].reverse().slice(-14));
        }
      }
    } finally {
      setLoading(false);
    }
  }, [timeline.length, weightsDraft]);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const handleTrain = async () => {
    setBanner(null);
    setTrainingBusy(true);
    try {
      const res = await fetch('/api/distributed-rl/train', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ episodes: episodesInput, stepsPerEpisode: stepsInput }),
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        setBanner({ type: 'error', text: data.error || 'Training failed.' });
      } else {
        setBanner({
          type: 'success',
          text: `${data.message} Accuracy ${(data.finalAccuracy * 100).toFixed(1)}%, Legit Preserved ${(data.legitPreservation * 100).toFixed(1)}%.`,
        });
        await loadStatus();
      }
    } catch (err: any) {
      setBanner({ type: 'error', text: err?.message || 'Training request failed.' });
    } finally {
      setTrainingBusy(false);
    }
  };

  const handleRunScenario = async (choice?: DistributedScenarioId | 'ALL_ADAPTIVE_SEQUENCE') => {
    const targetChoice = choice || selectedScenario;
    setSelectedScenario(targetChoice);
    setBanner(null);
    setSimBusy(true);
    try {
      const res = await fetch('/api/distributed-rl/simulate-scenario', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scenarioId: targetChoice,
          steps: targetChoice === 'ALL_ADAPTIVE_SEQUENCE' ? 7 : 6,
          stageMitigationRule: true,
        }),
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        setBanner({ type: 'error', text: data.error || 'Scenario simulation failed.' });
      } else {
        setTimeline(data.timeline || []);
        setSimSummary(data.summary || null);
        setBanner({
          type: 'success',
          text: `Controlled Simulation (${targetChoice}): Accuracy ${(data.summary.avgAccuracy * 100).toFixed(1)}%, Effectiveness ${(data.summary.avgEffectiveness * 100).toFixed(1)}%, Legit Preserved ${(data.summary.avgLegitPreservation * 100).toFixed(1)}%, Action Transitions: ${data.summary.actionTransitions}.`,
        });
        await loadStatus();
      }
    } catch (err: any) {
      setBanner({ type: 'error', text: err?.message || 'Simulation error.' });
    } finally {
      setSimBusy(false);
    }
  };

  const handleSaveWeights = async () => {
    if (!weightsDraft) return;
    setBanner(null);
    try {
      const res = await fetch('/api/distributed-rl/reward-config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(weightsDraft),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBanner({ type: 'error', text: data.error || 'Administrator login required to edit reward weights.' });
        return;
      }
      if (!res.ok) {
        setBanner({ type: 'error', text: data.error || 'Failed to update reward weights.' });
        return;
      }
      setWeightsDraft(data.rewardWeights);
      setBanner({ type: 'success', text: 'Updated Distributed Double-DQN reward function weights.' });
      await loadStatus();
    } catch (err: any) {
      setBanner({ type: 'error', text: err?.message || 'Failed to update reward weights.' });
    }
  };

  const handleStageManualMitigation = async () => {
    setBanner(null);
    try {
      const res = await fetch('/api/distributed-rl/mitigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ action: manualAction, confidence: 0.92 }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBanner({ type: 'error', text: data.error || 'Administrator login required to apply firewall actions.' });
        return;
      }
      if (!res.ok) {
        setBanner({ type: 'error', text: data.error || 'Failed to apply mitigation action.' });
        return;
      }
      setBanner({ type: 'success', text: data.message });
      await loadStatus();
    } catch (err: any) {
      setBanner({ type: 'error', text: err?.message || 'Mitigation call failed.' });
    }
  };

  const handleResetAgent = async () => {
    setBanner(null);
    try {
      const res = await fetch('/api/distributed-rl/reset', {
        method: 'POST',
        credentials: 'include',
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBanner({ type: 'error', text: data.error || 'Administrator login required to reset policy.' });
        return;
      }
      setBanner({ type: 'success', text: data.message || 'Policy reset.' });
      await loadStatus();
    } catch (err: any) {
      setBanner({ type: 'error', text: err?.message || 'Reset error.' });
    }
  };

  const latestDecision: DistributedDecisionRecord | null =
    timeline.length > 0 ? timeline[timeline.length - 1] : statusData?.latestDecision || null;
  const activeTelemetry: DistributedWindowTelemetry | null =
    latestDecision?.telemetry || statusData?.liveTelemetry || null;
  const stability: DistributedStabilityMetrics | null = statusData?.stability || null;
  const episodes: DistributedTrainingEpisode[] = statusData?.episodes || [];
  const scenarios: any[] = statusData?.scenarios || [];

  return (
    <div className="space-y-6">
      {/* Header & Safeguard Notice */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white tracking-tight flex items-center gap-2">
            <GitBranch className="w-5 h-5 text-cyan-400" />
            <span>Adaptive Distributed Double-DQN &amp; Multi-IP Behavioral Engine</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            18-Feature Aggregated State · Prioritized Experience Replay (PER) · Target Network · 8-Action Progressive Mitigation · Safeguard:{' '}
            <span className="font-mono text-emerald-300">
              {statusData?.safeLearningMode ? 'SAFE_LEARNING_MODE (No OS block during training)' : 'MONITOR'}
            </span>{' '}
            · Firewall Mode: <span className="font-mono text-amber-300">{statusData?.firewallExecutionMode || 'MONITOR'}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => handleRunScenario('ALL_ADAPTIVE_SEQUENCE')}
            disabled={simBusy}
            className="flex items-center gap-1.5 px-3.5 py-2 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs rounded-lg"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>{simBusy ? 'Running Sequence...' : 'Run Shifting Adaptive Sequence'}</span>
          </button>
          <button
            onClick={handleTrain}
            disabled={trainingBusy}
            className="flex items-center gap-1.5 px-3.5 py-2 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-bold text-xs rounded-lg"
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>{trainingBusy ? 'Training PER Double-DQN...' : 'Train Double-DQN'}</span>
          </button>
        </div>
      </div>

      {banner && (
        <div
          className={`p-3 rounded-lg border text-xs flex items-center gap-2 ${
            banner.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
              : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
          }`}
        >
          {banner.type === 'success' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <AlertTriangle className="w-4 h-4 shrink-0" />
          )}
          <span>{banner.text}</span>
        </div>
      )}

      {/* Multi-IP & IP-Rotation KPIs */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
        <StatCard
          title="Global RPS"
          value={activeTelemetry ? activeTelemetry.globalRequestsPerSec.toFixed(1) : '0.0'}
          subtitle={`Max IP RPS: ${activeTelemetry ? activeTelemetry.maxPerIpRps.toFixed(1) : '0.0'}`}
          accent="cyan"
        />
        <StatCard
          title="Unique Source IPs"
          value={activeTelemetry?.uniqueSourceIps ?? 0}
          subtitle={`Suspicious: ${activeTelemetry?.suspiciousSourceCount ?? 0}`}
          accent="blue"
        />
        <StatCard
          title="New IP Arrival /s"
          value={activeTelemetry ? activeTelemetry.newIpArrivalRate.toFixed(1) : '0.0'}
          subtitle={`Rotation vel: ${activeTelemetry ? (activeTelemetry.ipRotationVelocity * 100).toFixed(0) : 0}%`}
          accent="amber"
        />
        <StatCard
          title="Pattern & Severity"
          value={activeTelemetry?.inferredPattern.replace(/_/g, ' ') || 'BENIGN'}
          subtitle={`Context: ${latestDecision?.evaluationContext || 'LIVE_MONITOR'}`}
          accent={activeTelemetry?.inferredPattern.includes('BENIGN') || activeTelemetry?.inferredPattern.includes('LEGITIMATE') ? 'emerald' : 'rose'}
        />
        <StatCard
          title="RL Selected Action"
          value={latestDecision?.selectedAction.replace(/_/g, ' ') || 'ALLOW TRAFFIC'}
          subtitle={
            latestDecision
              ? `Conf ${(latestDecision.confidence * 100).toFixed(0)}% · Rew ${latestDecision.rawReward.toFixed(1)}`
              : 'Idle monitor'
          }
          accent="cyan"
        />
        <StatCard
          title="Effectiveness / Legit"
          value={
            latestDecision
              ? `${(latestDecision.mitigationEffectiveness * 100).toFixed(0)}% / ${(latestDecision.legitimateTrafficPreserved * 100).toFixed(0)}%`
              : '100% / 100%'
          }
          subtitle={`Model: ${statusData?.versionTag || 'Untrained'}`}
          accent="emerald"
        />
      </div>

      {/* Controlled 6-Scenario Simulation Arena */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Layers className="w-4 h-4 text-cyan-400" />
              <span>Controlled Distributed Scenarios (Isolated RFC5737/RFC6598 Synthetic Pools — Tag: CONTROLLED_SIMULATION)</span>
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Click any scenario to test single-IP floods, multi-IP floods, continuous IP rotation, 1,000-IP low-rate swarms, or legitimate flash crowds.
            </p>
          </div>
          {simSummary && (
            <div className="text-[11px] font-mono text-cyan-300 bg-slate-950 px-3 py-1.5 rounded border border-slate-800">
              Seq Acc {(simSummary.avgAccuracy * 100).toFixed(1)}% · Eff {(simSummary.avgEffectiveness * 100).toFixed(1)}% · Legit{' '}
              {(simSummary.avgLegitPreservation * 100).toFixed(1)}% · Transitions {simSummary.actionTransitions}
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {scenarios.map((sc) => (
            <button
              key={sc.id}
              onClick={() => handleRunScenario(sc.id)}
              disabled={simBusy}
              className={`text-left p-3.5 rounded-lg border transition-colors ${
                selectedScenario === sc.id
                  ? 'bg-cyan-950/40 border-cyan-500/50'
                  : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between text-xs font-bold text-white">
                <span>
                  {sc.code}: {sc.title}
                </span>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                    sc.groundTruth === 1 ? 'bg-rose-950 text-rose-300 border border-rose-500/30' : 'bg-emerald-950 text-emerald-300 border border-emerald-500/30'
                  }`}
                >
                  {sc.groundTruth === 1 ? 'ATTACK' : 'BENIGN'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">{sc.description}</p>
            </button>
          ))}
        </div>

        {/* Adaptation Chart + Step Timeline */}
        <div className="grid grid-cols-1 lg:grid-cols-5 gap-5 pt-2">
          <div className="lg:col-span-2 bg-slate-950/70 border border-slate-800 rounded-lg p-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              Action Adaptation &amp; Reward Trajectory
            </h3>
            <DistributedAdaptationChart decisions={timeline} />
          </div>

          <div className="lg:col-span-3 bg-slate-950/70 border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center justify-between">
              <span>Decision &amp; Policy Transition Log ({timeline.length} windows)</span>
              <span className="font-mono text-[10px] text-slate-500">Zero naive IP-only blocking</span>
            </div>
            <div className="max-h-64 overflow-y-auto">
              <table className="w-full text-left text-[11px] font-mono">
                <thead className="bg-slate-950 text-slate-500 border-b border-slate-800 sticky top-0">
                  <tr>
                    <th className="px-3 py-2">Scenario / Pattern</th>
                    <th className="px-3 py-2 text-right">IPs / Rot%</th>
                    <th className="px-3 py-2">Selected Action</th>
                    <th className="px-3 py-2 text-right">Eff / Legit</th>
                    <th className="px-3 py-2 text-right">Reward</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {timeline.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-3 py-6 text-center text-slate-500 font-sans">
                        Run a scenario above to inspect adaptive action selection.
                      </td>
                    </tr>
                  ) : (
                    timeline.map((d) => (
                      <tr key={d.id} className="hover:bg-slate-900/60">
                        <td className="px-3 py-2">
                          <div className="text-slate-200 font-semibold">{d.telemetry.inferredPattern}</div>
                          <div className="text-[10px] text-slate-500">{d.scenarioId || d.evaluationContext}</div>
                        </td>
                        <td className="px-3 py-2 text-right text-slate-300">
                          {d.telemetry.uniqueSourceIps} / {(d.telemetry.ipRotationVelocity * 100).toFixed(0)}%
                        </td>
                        <td className="px-3 py-2">
                          <span className="px-1.5 py-0.5 rounded bg-cyan-950/70 border border-cyan-500/30 text-cyan-300">
                            {d.selectedAction}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-right text-emerald-300">
                          {(d.mitigationEffectiveness * 100).toFixed(0)}% / {(d.legitimateTrafficPreserved * 100).toFixed(0)}%
                        </td>
                        <td className={`px-3 py-2 text-right font-bold ${d.rawReward >= 0 ? 'text-emerald-400' : 'text-rose-400'}`}>
                          {d.rawReward.toFixed(1)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>

      {/* Behavioral Correlation Clusters + 18-Feature Privacy-Conscious State */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            <span>Behavioral Correlation Clusters &amp; Shared Subnet Guard</span>
          </h2>
          {!activeTelemetry || activeTelemetry.clusters.length === 0 ? (
            <div className="text-xs text-slate-500 py-4">
              No coordinated behavioral clusters detected in current telemetry window.
            </div>
          ) : (
            <div className="space-y-2.5">
              {activeTelemetry.clusters.map((c, idx) => (
                <div key={`${c.clusterId}-${idx}`} className="p-3 bg-slate-950/80 border border-slate-800 rounded-lg text-xs space-y-1">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-cyan-300 font-bold">
                      {c.clusterId} · {c.pattern}
                    </span>
                    <span className="text-amber-300">Conf {(c.confidence * 100).toFixed(0)}%</span>
                  </div>
                  <div className="text-[11px] text-slate-400 font-mono">
                    IPs: {c.uniqueSourceIps} · Subnets: {c.uniqueSubnets} ({c.topSubnet}) · Similarity:{' '}
                    {(c.behavioralSimilarity * 100).toFixed(0)}% · Combined RPS: {c.combinedRps}
                  </div>
                  <div className="text-[11px] text-slate-300">{c.evidence.join(' | ')}</div>
                  {c.sharedSubnetBenignCaution && (
                    <div className="text-[10px] text-emerald-300 font-mono">
                      Shared-subnet caution active: mixed benign handshakes observed — avoiding blanket subnet drop.
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          {activeTelemetry && activeTelemetry.sharedSubnetsObserved.length > 0 && (
            <div className="pt-2 border-t border-slate-800">
              <div className="text-[11px] font-semibold text-slate-400 mb-1.5">Top /24 Subnets Observed</div>
              <div className="flex flex-wrap gap-2 text-[11px] font-mono">
                {activeTelemetry.sharedSubnetsObserved.map((s) => (
                  <span
                    key={s.subnet}
                    className={`px-2 py-1 rounded border ${
                      s.benignMixed
                        ? 'bg-emerald-950/40 border-emerald-500/30 text-emerald-300'
                        : 'bg-slate-950 border-slate-700 text-slate-300'
                    }`}
                  >
                    {s.subnet} ({s.uniqueIps} IPs · {s.totalRequests} req{s.benignMixed ? ' · benign-mixed' : ''})
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* 18-Feature Privacy-Conscious State + Q-Value Breakdown */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>Privacy-Conscious 18-Feature RL State &amp; Action Q-Values</span>
          </h2>
          <p className="text-[11px] text-slate-400">
            Normalized aggregate traffic telemetry fed to Double-DQN without exposing or learning on raw individual IPs:
          </p>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5 text-[10px] font-mono">
            {FEATURE_LABELS_18.map((lbl, idx) => {
              const v = activeTelemetry?.normalizedState18?.[idx] ?? 0;
              return (
                <div key={lbl} className="bg-slate-950/70 border border-slate-800 rounded px-2 py-1 flex items-center justify-between">
                  <span className="text-slate-400 truncate pr-1">{lbl}</span>
                  <span className={v > 0.7 ? 'text-rose-300 font-bold' : v > 0.4 ? 'text-amber-300' : 'text-cyan-300'}>
                    {v.toFixed(2)}
                  </span>
                </div>
              );
            })}
          </div>

          {latestDecision && (
            <div className="pt-2 border-t border-slate-800 space-y-1.5">
              <div className="text-[11px] font-semibold text-slate-400">8-Action Double-DQN Q-Value Vector</div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 text-[10px] font-mono">
                {PROGRESSIVE_ACTIONS.map((act, idx) => (
                  <div
                    key={act}
                    className={`px-2 py-1 rounded border flex items-center justify-between ${
                      latestDecision.actionIndex === idx
                        ? 'bg-cyan-950/60 border-cyan-500/50 text-cyan-200 font-bold'
                        : 'bg-slate-950 border-slate-800 text-slate-400'
                    }`}
                  >
                    <span className="truncate pr-1">{act.replace(/_/g, ' ')}</span>
                    <span>{(latestDecision.qValues[idx] ?? 0).toFixed(2)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Training Stability, Reward Function & Admin Policy Controls */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-emerald-400" />
              <span>Double-DQN Training &amp; PER Stability Monitoring</span>
            </h2>
            <div className="flex items-center gap-2 text-xs font-mono">
              <label className="text-slate-400">
                Ep:
                <input
                  type="number"
                  min={4}
                  max={100}
                  value={episodesInput}
                  onChange={(e) => setEpisodesInput(Number(e.target.value) || 20)}
                  className="ml-1 w-14 px-1.5 py-0.5 bg-slate-950 border border-slate-700 rounded text-slate-200"
                />
              </label>
              <label className="text-slate-400">
                Steps:
                <input
                  type="number"
                  min={6}
                  max={40}
                  value={stepsInput}
                  onChange={(e) => setStepsInput(Number(e.target.value) || 12)}
                  className="ml-1 w-14 px-1.5 py-0.5 bg-slate-950 border border-slate-700 rounded text-slate-200"
                />
              </label>
            </div>
          </div>

          {stability && (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono">
              <div className="p-2 bg-slate-950 rounded border border-slate-800">
                <div className="text-slate-500 text-[10px]">TD Loss (EMA)</div>
                <div className="text-cyan-300 font-bold">{stability.meanTdLoss.toFixed(4)}</div>
              </div>
              <div className="p-2 bg-slate-950 rounded border border-slate-800">
                <div className="text-slate-500 text-[10px]">Mean Q / Epsilon</div>
                <div className="text-emerald-300 font-bold">
                  {stability.meanQValue.toFixed(2)} / {stability.epsilon.toFixed(3)}
                </div>
              </div>
              <div className="p-2 bg-slate-950 rounded border border-slate-800">
                <div className="text-slate-500 text-[10px]">Effective LR</div>
                <div className="text-amber-300 font-bold">{stability.effectiveLearningRate.toFixed(5)}</div>
              </div>
              <div className="p-2 bg-slate-950 rounded border border-slate-800">
                <div className="text-slate-500 text-[10px]">PER Replay Buffer</div>
                <div className="text-white font-bold">{stability.replayBufferSize} exps</div>
              </div>
            </div>
          )}

          <DistributedTrainingCurveChart episodes={episodes} />
        </div>

        {/* Reward Configuration & Manual Progressive Mitigation */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Sliders className="w-4 h-4 text-amber-400" />
              <span>Configurable Adaptive Reward Weights &amp; Policy Controls</span>
            </h2>
            <span className="text-[10px] font-mono text-amber-300 flex items-center gap-1">
              <Lock className="w-3 h-3" /> Admin-Gated
            </span>
          </div>

          {weightsDraft && (
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 text-xs font-mono">
              {[
                { key: 'attackDetectionWeight', label: 'Detection Reward' },
                { key: 'mitigationEffectivenessWeight', label: 'Effectiveness Bonus' },
                { key: 'legitimatePreservationWeight', label: 'Legit Preservation' },
                { key: 'fpPenaltyWeight', label: 'FP Penalty' },
                { key: 'fnPenaltyWeight', label: 'FN Penalty' },
                { key: 'overMitigationPenaltyWeight', label: 'Over-Mitigation Pen' },
              ].map((item) => (
                <label key={item.key} className="bg-slate-950/70 border border-slate-800 p-2 rounded">
                  <span className="text-[10px] text-slate-400 block mb-1">{item.label}</span>
                  <input
                    type="number"
                    step={0.5}
                    min={0}
                    max={50}
                    value={(weightsDraft as any)[item.key]}
                    onChange={(e) =>
                      setWeightsDraft({ ...weightsDraft, [item.key]: Number(e.target.value) })
                    }
                    className="w-full px-2 py-1 bg-slate-900 border border-slate-700 rounded text-cyan-300"
                  />
                </label>
              ))}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <button
              onClick={handleSaveWeights}
              className="px-3.5 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs rounded-lg"
            >
              Save Reward Weights
            </button>
            <button
              onClick={handleResetAgent}
              className="flex items-center gap-1.5 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-rose-300 border border-slate-700 rounded-lg text-xs"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset Double-DQN Policy</span>
            </button>
          </div>

          <div className="pt-3 border-t border-slate-800 space-y-2">
            <div className="text-[11px] font-semibold text-slate-300">
              Stage Progressive Mitigation Rule (Admin-Gated · Respects {statusData?.firewallExecutionMode || 'MONITOR'} Mode)
            </div>
            <div className="flex flex-wrap gap-2 text-xs font-mono">
              <select
                value={manualAction}
                onChange={(e) => setManualAction(e.target.value as DistributedMitigationAction)}
                className="flex-1 min-w-[200px] px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              >
                {PROGRESSIVE_ACTIONS.map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
              <button
                onClick={handleStageManualMitigation}
                className="px-3.5 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold rounded-lg"
              >
                Stage Action
              </button>
            </div>
          </div>
        </div>
      </div>

      {loading && (
        <div className="text-center text-xs text-slate-500 py-4">Loading Distributed RL telemetry...</div>
      )}
    </div>
  );
};
