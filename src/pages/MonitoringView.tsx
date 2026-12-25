import React, { useEffect, useState } from 'react';
import { Activity, Play, Square, Network, Radio, Server } from 'lucide-react';
import { StatCard } from '../components/StatCard.tsx';
import { DetectionTable } from '../components/DetectionTable.tsx';
import { OperatingMode, PredictionResult } from '../ml/types.ts';

interface MonitoringViewProps {
  readOnly?: boolean;
  operatingMode: OperatingMode;
  isSimulating: boolean;
  speedMs: number;
  activeModel: string;
  recentDetections: PredictionResult[];
  onSetOperatingMode?: (mode: OperatingMode) => Promise<void>;
  onStartSimulation?: (speedMs?: number) => void;
  onStopSimulation?: () => void;
  onSetModel?: (model: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE') => void;
  onStepSample?: () => void;
}

export const MonitoringView: React.FC<MonitoringViewProps> = ({
  readOnly = false,
  operatingMode,
  isSimulating,
  speedMs,
  activeModel,
  recentDetections,
  onSetOperatingMode,
  onStartSimulation,
  onStopSimulation,
  onSetModel,
  onStepSample,
}) => {
  const [hostInfo, setHostInfo] = useState<any>(null);
  const [selectedSpeed, setSelectedSpeed] = useState<number>(speedMs);

  const fetchInterfaces = async () => {
    try {
      const r = await fetch('/api/monitoring/interfaces');
      if (r.ok) setHostInfo(await r.json());
    } catch {}
  };

  useEffect(() => {
    fetchInterfaces();
    const id = setInterval(fetchInterfaces, 4000);
    return () => clearInterval(id);
  }, []);

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <Activity className="w-5 h-5 text-cyan-400" />
            <span>Live Network Monitoring & Dataset Replay Engine</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Monitor mode observes genuine host HTTP interface rates without fabricating attacks. Switch explicitly to Simulation mode to replay TSD-DDoS 2026 or Orion 2026 rows.
          </p>
        </div>

        {!readOnly && <div className="flex items-center gap-2">
          <button
            onClick={() => onSetOperatingMode?.('MONITOR')}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold border ${
              operatingMode === 'MONITOR'
                ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                : 'bg-slate-950 text-slate-400 border-slate-800'
            }`}
          >
            Real Monitor Mode
          </button>
          <button
            onClick={() => onSetOperatingMode?.('SIMULATION')}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold border ${
              operatingMode === 'SIMULATION'
                ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                : 'bg-slate-950 text-slate-400 border-slate-800'
            }`}
          >
            Dataset Simulation Mode
          </button>
        </div>}
      </div>

      {/* Host Telemetry Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard title="Operating Mode" value={operatingMode} subtitle={`FW: ${hostInfo?.firewallMode || 'MONITOR'}`} accent={operatingMode === 'MONITOR' ? 'emerald' : 'amber'} icon={<Radio className="w-4 h-4" />} />
        <StatCard title="Live HTTP Rate (10s)" value={`${hostInfo?.liveHttpMetrics10s?.requestsPerSec ?? 0} req/s`} subtitle={`${hostInfo?.liveHttpMetrics10s?.totalRequests10s ?? 0} recent requests`} accent="cyan" icon={<Activity className="w-4 h-4" />} />
        <StatCard title="Host Byte Throughput" value={`${hostInfo?.liveHttpMetrics10s?.bytesPerSec ?? 0} B/s`} subtitle={hostInfo?.hostname || 'localhost'} accent="blue" icon={<Server className="w-4 h-4" />} />
        <StatCard title="Active Interfaces" value={hostInfo?.interfaces?.length ?? 0} subtitle={`OS: ${hostInfo?.platform || 'win32/linux'}`} accent="cyan" icon={<Network className="w-4 h-4" />} />
      </div>

      {/* Replay Stream & Host Interfaces */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Dataset Replay & Model Evaluation Stream
          </h2>
          {readOnly ? (
            <p className="text-xs text-slate-400 font-mono">
              Replay: {isSimulating ? `running at ${speedMs} ms` : 'stopped'} · Model: {activeModel}. Replay controls are administrator only.
            </p>
          ) : (<>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div>
              <label className="text-slate-400 block mb-1">Active Inference Model</label>
              <select
                value={activeModel}
                onChange={(e) => onSetModel?.(e.target.value as any)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-slate-200 font-mono"
              >
                <option value="DQN_ADAPTIVE">Adaptive DQN (Recommended)</option>
                <option value="DQN_STANDARD">Standard DQN</option>
                <option value="RANDOM_FOREST">Random Forest</option>
              </select>
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Replay Interval: {selectedSpeed} ms</label>
              <input
                type="range"
                min={150}
                max={1500}
                step={50}
                value={selectedSpeed}
                onChange={(e) => setSelectedSpeed(parseInt(e.target.value))}
                className="w-full accent-cyan-500 mt-2"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-2 pt-2">
            {!isSimulating ? (
              <button
                onClick={() => onStartSimulation?.(selectedSpeed)}
                className="flex items-center gap-2 px-4 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs rounded-lg"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                Start Replay Simulation
              </button>
            ) : (
              <button
                onClick={onStopSimulation}
                className="flex items-center gap-2 px-4 py-2 bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs rounded-lg"
              >
                <Square className="w-3.5 h-3.5 fill-current" />
                Stop Replay
              </button>
            )}
            <button
              onClick={onStepSample}
              className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs rounded-lg font-medium"
            >
              Step Single Record
            </button>
          </div>
          </>)}
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
            Discovered Host Network Interfaces (Protected from Self-Block)
          </h2>
          <div className="max-h-44 overflow-y-auto space-y-1.5 font-mono text-xs">
            {(hostInfo?.interfaces || []).map((ifc: any, idx: number) => (
              <div key={idx} className="flex items-center justify-between p-2 bg-slate-950 rounded border border-slate-800">
                <span className="text-cyan-300">{ifc.name} ({ifc.family})</span>
                <span className="text-slate-200">{ifc.address}</span>
                <span className="text-[10px] text-slate-500">{ifc.internal ? 'LOOPBACK' : 'NIC'}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <DetectionTable detections={recentDetections} showFilters={true} />
    </div>
  );
};
