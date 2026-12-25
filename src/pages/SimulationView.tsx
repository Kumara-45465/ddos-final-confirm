import React, { useState } from 'react';
import {
  Play,
  Square,
  FastForward,
  Activity,
  Layers,
  Sparkles,
  Zap,
  ArrowRight,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  XCircle,
} from 'lucide-react';
import { DetectionTable } from '../components/DetectionTable.tsx';
import { PredictionResult } from '../ml/types.ts';

interface SimulationViewProps {
  isSimulating: boolean;
  speedMs: number;
  currentStage: number;
  activeModel: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE';
  cumulativeReward: number;
  totalProcessed: number;
  lastDetection: PredictionResult | null;
  recentDetections: PredictionResult[];
  adaptiveTelemetry: any;
  onStartSimulation: (speed?: number) => void;
  onStopSimulation: () => void;
  onSetModel: (model: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE') => void;
  onStepSample: () => void;
  onReset: () => void;
}

export const SimulationView: React.FC<SimulationViewProps> = ({
  isSimulating,
  speedMs,
  currentStage,
  activeModel,
  cumulativeReward,
  totalProcessed,
  lastDetection,
  recentDetections,
  adaptiveTelemetry,
  onStartSimulation,
  onStopSimulation,
  onSetModel,
  onStepSample,
  onReset,
}) => {
  const [selectedSpeed, setSelectedSpeed] = useState<number>(speedMs || 400);

  const stageDescriptions: Record<number, { title: string; subtitle: string; tag: string }> = {
    1: {
      title: 'Stage 1: Common Volumetric DDoS',
      subtitle: 'High packet-per-second SYN floods and massive UDP floods against standard web servers.',
      tag: 'SYN / UDP FLOODS',
    },
    2: {
      title: 'Stage 2: Application Layer & Slowloris',
      subtitle: 'Complete TCP handshakes with repetitive HTTP requests and low-rate connection starvation.',
      tag: 'HTTP GET / SLOWLORIS',
    },
    3: {
      title: 'Stage 3: Unseen Shifting Distribution',
      subtitle: 'Low-and-Slow pulsing bursts with abnormal TCP FIN/RST flags designed to bypass static thresholds.',
      tag: 'PULSING / LOW-RATE',
    },
    4: {
      title: 'Stage 4: Blended Multi-Vector Surges',
      subtitle: 'Legitimate flash crowd traffic intermingled with coordinated distributed attack pulses.',
      tag: 'BLENDED TRAFFIC',
    },
  };

  const handleSpeedChange = (speed: number) => {
    setSelectedSpeed(speed);
    if (isSimulating) {
      onStopSimulation();
      setTimeout(() => onStartSimulation(speed), 50);
    }
  };

  return (
    <div className="space-y-6">
      {/* Simulation Master Control Bar */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="relative flex h-2.5 w-2.5">
                {isSimulating ? (
                  <>
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                    <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-emerald-500"></span>
                  </>
                ) : (
                  <span className="h-2.5 w-2.5 rounded-full bg-slate-600"></span>
                )}
              </span>
              <h1 className="text-base font-bold text-white tracking-tight">
                Live Traffic Simulation Arena
              </h1>
            </div>
            <p className="text-xs text-slate-400">
              Stream live network-flow records into the active model, compute consequence rewards, and trigger continuous online policy updates.
            </p>
          </div>

          {/* Action Buttons */}
          <div className="flex flex-wrap items-center gap-2.5">
            {!isSimulating ? (
              <button
                onClick={() => onStartSimulation(selectedSpeed)}
                className="flex items-center gap-2 px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold text-xs rounded-lg transition-all shadow-lg shadow-emerald-950/60"
              >
                <Play className="w-4 h-4 fill-current" />
                <span>START SIMULATION</span>
              </button>
            ) : (
              <button
                onClick={onStopSimulation}
                className="flex items-center gap-2 px-5 py-2.5 bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs rounded-lg transition-all shadow-lg shadow-rose-950/60"
              >
                <Square className="w-4 h-4 fill-current" />
                <span>STOP SIMULATION</span>
              </button>
            )}

            <button
              onClick={onStepSample}
              disabled={isSimulating}
              className="flex items-center gap-2 px-3.5 py-2.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-cyan-400 border border-slate-700 rounded-lg text-xs font-semibold transition-colors"
            >
              <FastForward className="w-3.5 h-3.5" />
              <span>Step 1 Flow</span>
            </button>
          </div>
        </div>

        {/* Secondary Configuration Row */}
        <div className="mt-5 pt-4 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-4 text-xs">
          {/* Active Model Selector */}
          <div className="flex items-center gap-2">
            <span className="text-slate-400 font-medium">Model Under Test:</span>
            <div className="flex items-center p-0.5 bg-slate-950 border border-slate-800 rounded-lg">
              {(
                [
                  { id: 'RANDOM_FOREST', label: 'Random Forest (Baseline)' },
                  { id: 'DQN_STANDARD', label: 'DQN (Static Reward)' },
                  { id: 'DQN_ADAPTIVE', label: 'DQN (Adaptive Reward)' },
                ] as const
              ).map((m) => (
                <button
                  key={m.id}
                  onClick={() => onSetModel(m.id)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
                    activeModel === m.id
                      ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>

          {/* Speed Controls */}
          <div className="flex items-center gap-2">
            <span className="text-slate-400 font-medium">Stream Interval:</span>
            <div className="flex items-center p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono">
              {[150, 300, 600, 1000].map((s) => (
                <button
                  key={s}
                  onClick={() => handleSpeedChange(s)}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                    selectedSpeed === s
                      ? 'bg-slate-800 text-cyan-400'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {s}ms
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* 4 Multi-Stage Progression Indicator */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
        {[1, 2, 3, 4].map((stg) => {
          const isCurrent = currentStage === stg;
          const info = stageDescriptions[stg];
          return (
            <div
              key={stg}
              className={`p-4 rounded-lg border transition-all ${
                isCurrent
                  ? 'bg-slate-900 border-cyan-500 shadow-md shadow-cyan-950/40'
                  : 'bg-slate-950/60 border-slate-800/80 opacity-70'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <span className="text-[11px] font-mono font-bold text-slate-400">
                  STAGE 0{stg}
                </span>
                {isCurrent && (
                  <span className="px-1.5 py-0.5 rounded text-[10px] font-bold font-mono bg-cyan-500 text-slate-950 uppercase">
                    ACTIVE STREAM
                  </span>
                )}
              </div>
              <h3 className="text-xs font-bold text-white mb-1">{info.title}</h3>
              <p className="text-[11px] text-slate-400 leading-snug line-clamp-2">
                {info.subtitle}
              </p>
            </div>
          );
        })}
      </div>

      {/* Live Step-By-Step Decision Inspector */}
      {lastDetection && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Zap className="w-4 h-4 text-cyan-400" />
              <h2 className="text-xs font-bold uppercase tracking-wider text-slate-300">
                Latest Decision & Reward Feedback Inspection
              </h2>
            </div>
            <span className="text-xs font-mono text-slate-500">
              Flow ID: {lastDetection.trafficId}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mt-4">
            {/* Model Prediction */}
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <span className="text-[11px] text-slate-400 block mb-1">Model Decision</span>
              <div className="flex items-center gap-2">
                {lastDetection.prediction === 1 ? (
                  <div className="flex items-center gap-1.5 text-rose-400 font-bold text-sm">
                    <ShieldAlert className="w-4 h-4 text-rose-500" />
                    <span>DDoS ATTACK</span>
                  </div>
                ) : (
                  <div className="flex items-center gap-1.5 text-emerald-400 font-bold text-sm">
                    <ShieldCheck className="w-4 h-4 text-emerald-500" />
                    <span>NORMAL TRAFFIC</span>
                  </div>
                )}
              </div>
              <div className="text-[11px] text-slate-500 font-mono mt-1">
                Confidence: {(lastDetection.confidence * 100).toFixed(1)}%
              </div>
            </div>

            {/* Actual Ground Truth */}
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <span className="text-[11px] text-slate-400 block mb-1">Ground Truth Label</span>
              <div className="flex items-center gap-2">
                <span
                  className={`font-bold text-sm ${
                    lastDetection.actualLabel === 1 ? 'text-rose-400' : 'text-emerald-400'
                  }`}
                >
                  {lastDetection.actualLabel === 1 ? 'DDOS ATTACK' : 'NORMAL'}
                </span>
              </div>
              <div className="text-[11px] font-mono mt-1 flex items-center gap-1">
                {lastDetection.isCorrect ? (
                  <span className="text-emerald-400 flex items-center gap-1 font-semibold">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    CORRECT MATCH
                  </span>
                ) : (
                  <span className="text-rose-400 flex items-center gap-1 font-semibold">
                    <XCircle className="w-3.5 h-3.5" />
                    MISCLASSIFIED
                  </span>
                )}
              </div>
            </div>

            {/* Reward / Penalty Awarded */}
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <span className="text-[11px] text-slate-400 block mb-1">Consequence Feedback</span>
              <div
                className={`text-xl font-bold font-mono tabular-nums ${
                  lastDetection.reward >= 0 ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {lastDetection.reward > 0 ? `+${lastDetection.reward}` : lastDetection.reward}
              </div>
              <div className="text-[11px] text-slate-500 font-mono mt-0.5">
                Cumulative: {cumulativeReward.toFixed(1)}
              </div>
            </div>

            {/* Q-Values & Policy Update Status */}
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 font-mono">
              <span className="text-[11px] text-slate-400 block mb-1">Q-Value Outputs</span>
              {lastDetection.qValues ? (
                <div className="space-y-0.5 text-xs">
                  <div className="flex justify-between">
                    <span className="text-slate-400">Q(s, Normal):</span>
                    <span className="text-slate-200 tabular-nums">
                      {lastDetection.qValues[0].toFixed(3)}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Q(s, DDoS):</span>
                    <span className="text-slate-200 tabular-nums">
                      {lastDetection.qValues[1].toFixed(3)}
                    </span>
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-400">Ensemble Tree Votes</div>
              )}
            </div>
          </div>

          {/* Real-time IP Forensics & Hacker De-Anonymization Strip */}
          <div className="mt-4 pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
            <div className="flex flex-wrap items-center gap-4">
              <div>
                <span className="text-[10px] text-slate-500 uppercase block font-sans">Observed Flow IP</span>
                <span className="text-cyan-300 font-bold">{lastDetection.srcIp || '198.51.100.24'}</span>
              </div>
              <span className="text-slate-600">──▶</span>
              <div>
                <span className="text-[10px] text-slate-500 uppercase block font-sans">Unmasked Hacker Origin</span>
                <span className="text-rose-400 font-bold">{lastDetection.unmaskedRealIp || lastDetection.srcIp || '194.26.29.88'}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 uppercase block font-sans">Masking Technique</span>
                <span className="text-amber-300">{lastDetection.maskingType || 'DIRECT'}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 uppercase block font-sans">Perimeter Defense Status</span>
                <span className={lastDetection.mitigationStatus === 'KILLED_FIREWALL_DROP' ? 'text-rose-400 font-bold' : 'text-emerald-400'}>
                  {lastDetection.mitigationStatus || 'MONITORED'}
                </span>
              </div>
            </div>

            {lastDetection.prediction === 1 && lastDetection.mitigationStatus !== 'KILLED_FIREWALL_DROP' && (
              <button
                onClick={async () => {
                  await fetch('/api/ips/kill', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                      ip: lastDetection.srcIp,
                      unmaskedRealIp: lastDetection.unmaskedRealIp,
                      maskingType: lastDetection.maskingType,
                      reason: 'Manual kill from Live Simulation stream',
                    }),
                  });
                  onStepSample(); // refresh
                }}
                className="px-3 py-1.5 bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs rounded transition-colors shadow-md shadow-rose-950 flex items-center gap-1.5 font-sans"
              >
                <span>KILL THIS ATTACKER IP</span>
              </button>
            )}
          </div>
        </div>
      )}

      {/* Real-time Streaming Table */}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Streaming Telemetry Log
          </h2>
          <span className="text-xs text-slate-500 font-mono">
            {totalProcessed} total sessions processed
          </span>
        </div>
        <DetectionTable detections={recentDetections} />
      </div>
    </div>
  );
};
