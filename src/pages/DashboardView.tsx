import React from 'react';
import {
  Play,
  Square,
  Cpu,
  RotateCcw,
  Sparkles,
  Activity,
  GitBranch,
} from 'lucide-react';
import { StatCard } from '../components/StatCard.tsx';
import { DetectionTable } from '../components/DetectionTable.tsx';
import { DetectionResultsOverTimeChart, TrafficDistributionChart } from '../components/charts/AnalyticsCharts.tsx';
import { OperatingMode, PredictionResult } from '../ml/types.ts';
import { NavTab } from '../components/Sidebar.tsx';

interface DashboardViewProps {
  /** Hides every control; used for employee accounts. */
  readOnly?: boolean;
  stats: {
    totalTraffic: number;
    totalNormal: number;
    totalDDoS: number;
    accuracy: number;
    precision: number;
    recall: number;
    f1Score: number;
    fpr: number;
    fnr: number;
    cumulativeReward: number;
  };
  dashboardExtra: any;
  operatingMode: OperatingMode;
  isSimulating: boolean;
  activeModel: string;
  recentDetections: PredictionResult[];
  onStartSimulation?: () => void;
  onStopSimulation?: () => void;
  onNavigate?: (tab: NavTab) => void;
  onReset?: () => void;
  onQuickTest?: () => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  readOnly = false,
  stats,
  dashboardExtra,
  operatingMode,
  isSimulating,
  activeModel,
  recentDetections,
  onStartSimulation,
  onStopSimulation,
  onNavigate,
  onReset,
  onQuickTest,
}) => {
  const totalPackets = recentDetections.reduce((acc, r) => acc + (r.packetCount || 0), 0);
  const activeAttacks = recentDetections.filter((r) => r.prediction === 1).length;
  const attackDist: Record<string, number> = {};
  const protoDist: Record<string, number> = {};
  for (const r of recentDetections) {
    const atk = String(r.attackType || (r.prediction === 1 ? 'UNKNOWN_ATTACK' : 'BENIGN'));
    attackDist[atk] = (attackDist[atk] || 0) + 1;
    const proto = r.protocolName || 'TCP';
    protoDist[proto] = (protoDist[proto] || 0) + 1;
  }

  const evalAcc = dashboardExtra?.evaluatedTestAccuracy;

  return (
    <div className="space-y-6">
      {/* Control Banner */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-cyan-950/60 border border-cyan-500/30 rounded-lg text-cyan-400">
            <Activity className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-base font-bold text-white tracking-tight">
              SOC Security Overview ({operatingMode === 'SIMULATION' ? 'Simulation Replay' : 'Monitor Mode'})
            </h1>
            <p className="text-xs text-slate-400 font-mono">
              Active Model: {activeModel} ({dashboardExtra?.activeModelVersion || 'Untrained'}) · Dataset: {dashboardExtra?.activeDatasetId || 'tsd-ddos-2026-detection-train'}
            </p>
          </div>
        </div>

        {!readOnly && <div className="flex flex-wrap items-center gap-2">
          {!isSimulating ? (
            <button
              onClick={onStartSimulation}
              className="flex items-center gap-2 px-3.5 py-2 bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs rounded-lg transition-colors"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              <span>Start Dataset Replay (Simulation)</span>
            </button>
          ) : (
            <button
              onClick={onStopSimulation}
              className="flex items-center gap-2 px-3.5 py-2 bg-rose-600 hover:bg-rose-500 text-white font-semibold text-xs rounded-lg transition-colors"
            >
              <Square className="w-3.5 h-3.5 fill-current" />
              <span>Stop Simulation</span>
            </button>
          )}
          <button
            onClick={() => onNavigate?.('training')}
            className="flex items-center gap-1.5 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 rounded-lg text-xs font-medium"
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>Train Models</span>
          </button>
          <button
            onClick={onQuickTest}
            className="flex items-center gap-1.5 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium"
          >
            <Sparkles className="w-3.5 h-3.5 text-amber-400" />
            <span>Replay Single Sample</span>
          </button>
          <button
            onClick={onReset}
            className="flex items-center gap-1.5 px-3 py-2 bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-rose-400 border border-slate-800 rounded-lg text-xs font-medium"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        </div>}
      </div>

      {/* Primary KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
        <StatCard title="Packets Monitored" value={totalPackets.toLocaleString()} subtitle="Window & flow sum" accent="blue" />
        <StatCard title="Flows Monitored" value={stats.totalTraffic.toLocaleString()} subtitle={`${operatingMode} records`} accent="cyan" />
        <StatCard title="Attack Samples (labelled)" value={stats.totalDDoS.toLocaleString()} subtitle={`${activeAttacks} in recent 50`} accent="rose" />
        <StatCard title="Benign Traffic" value={stats.totalNormal.toLocaleString()} subtitle="Verified clean flows" accent="emerald" />
        <StatCard
          title="Blocked IPs"
          value={dashboardExtra?.activeRulesCount ?? 0}
          subtitle={`${dashboardExtra?.pendingApprovalsCount ?? 0} pending approval`}
          accent="amber"
        />
        <StatCard
          title="Evaluated Test Acc"
          value={typeof evalAcc === 'number' ? `${(evalAcc * 100).toFixed(1)}%` : 'Untrained'}
          subtitle={typeof evalAcc === 'number' ? `F1: ${((dashboardExtra?.evaluatedTestF1 || 0) * 100).toFixed(1)}%` : 'Train model to evaluate'}
          accent="cyan"
        />
      </div>

      {/* Adaptive Distributed Double-DQN & Multi-IP Telemetry Strip */}
      {dashboardExtra?.distributedSummary && (
        <div className="bg-slate-900/80 border border-cyan-500/30 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-cyan-950/70 border border-cyan-500/30 rounded-lg text-cyan-300">
              <GitBranch className="w-4 h-4" />
            </div>
            <div>
              <div className="text-xs font-bold text-white flex items-center gap-2">
                <span>Adaptive Distributed Double-DQN ({dashboardExtra.distributedSummary.versionTag})</span>
                <span className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-slate-950 border border-slate-700 text-cyan-300">
                  {dashboardExtra.distributedSummary.inferredPattern}
                </span>
              </div>
              <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                Unique IPs: {dashboardExtra.distributedSummary.uniqueSourceIps} · Suspicious:{' '}
                {dashboardExtra.distributedSummary.suspiciousSourceCount} · Rotation Arrival:{' '}
                {dashboardExtra.distributedSummary.newIpArrivalRate}/s · Selected Action:{' '}
                <span className="text-emerald-300 font-semibold">
                  {dashboardExtra.distributedSummary.selectedAction}
                </span>{' '}
                · Eff: {Math.round((dashboardExtra.distributedSummary.mitigationEffectiveness ?? 1) * 100)}%
              </div>
            </div>
          </div>
          {!readOnly && <button
            onClick={() => onNavigate?.('distributed-rl')}
            className="px-3 py-1.5 bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/40 rounded-lg text-xs font-semibold"
          >
            Open Distributed RL Engine →
          </button>}
        </div>
      )}

      {/* Charts + Global Map Preview */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-slate-900/80 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Real-Time Traffic & Detection Confidence
            </h2>
            <span className="text-[11px] font-mono text-slate-500">
              Host HTTP 10s: {dashboardExtra?.liveHttpMetrics10s?.requestsPerSec ?? 0} req/s
            </span>
          </div>
          <DetectionResultsOverTimeChart detections={recentDetections} />
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Benign vs DDoS Ratio
            </h2>
            <span className="text-[11px] font-mono text-slate-500">Evaluated stream</span>
          </div>
          <TrafficDistributionChart normalCount={stats.totalNormal} ddosCount={stats.totalDDoS} />
        </div>
      </div>

      {/* Distribution Breakdown + Interactive Map Preview */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4 space-y-4">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              Attack Type Distribution
            </h2>
            <div className="space-y-1.5 text-xs font-mono">
              {Object.entries(attackDist).length === 0 ? (
                <div className="text-slate-500 font-sans">No traffic classified yet.</div>
              ) : (
                Object.entries(attackDist)
                  .sort((a, b) => b[1] - a[1])
                  .slice(0, 6)
                  .map(([k, v]) => (
                    <div key={k} className="flex items-center justify-between bg-slate-950/70 px-2.5 py-1.5 rounded border border-slate-800">
                      <span className="text-slate-300 truncate">{k}</span>
                      <span className="text-cyan-400 font-bold">{v}</span>
                    </div>
                  ))
              )}
            </div>
          </div>

          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              Protocol Distribution
            </h2>
            <div className="grid grid-cols-3 gap-2 text-xs font-mono">
              {['TCP', 'UDP', 'ICMP'].map((p) => (
                <div key={p} className="bg-slate-950/70 p-2 rounded border border-slate-800 text-center">
                  <div className="text-slate-500 text-[10px]">{p}</div>
                  <div className="text-white font-bold">{protoDist[p] || 0}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

      </div>

      {/* Recent Attack & Flow Events */}
      <DetectionTable detections={recentDetections.slice(0, 12)} showFilters={false} />
    </div>
  );
};
