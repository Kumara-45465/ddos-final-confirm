import React, { useState, useEffect } from 'react';
import {
  Sliders,
  ShieldCheck,
  Save,
  RotateCcw,
  Flame,
  Info,
  Download,
  Database,
  Archive,
} from 'lucide-react';
import { RewardConfig, DQNConfig } from '../ml/types.ts';

interface SettingsViewProps {
  rewardConfig: RewardConfig;
  dqnConfig: DQNConfig;
  speedMs: number;
  adaptiveTelemetry: any;
  onSaveSettings: (settings: {
    rewardConfig?: Partial<RewardConfig>;
    dqnConfig?: Partial<DQNConfig>;
    simulationSpeedMs?: number;
  }) => Promise<void>;
  onResetDefaults: () => Promise<void>;
  onRequireAdmin?: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  rewardConfig,
  dqnConfig,
  speedMs,
  adaptiveTelemetry,
  onSaveSettings,
  onResetDefaults,
  onRequireAdmin,
}) => {
  const [rc, setRc] = useState<RewardConfig>(rewardConfig);
  const [dqn, setDqn] = useState<DQNConfig>(dqnConfig);
  const [speed, setSpeed] = useState<number>(speedMs);
  const [statusMsg, setStatusMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const [migrations, setMigrations] = useState<{ id: string; description: string; appliedAt: number }[]>([]);
  const [sysStatus, setSysStatus] = useState<any>(null);
  const [envStatus, setEnvStatus] = useState<any>(null);

  useEffect(() => {
    setRc(rewardConfig);
    setDqn(dqnConfig);
    setSpeed(speedMs);
  }, [rewardConfig, dqnConfig, speedMs]);

  useEffect(() => {
    Promise.all([
      fetch('/api/system/migrations').then((r) => r.json()).catch(() => ({ migrations: [] })),
      fetch('/api/settings').then((r) => r.json()).catch(() => null),
      fetch('/api/env/status').then((r) => r.json()).catch(() => null),
    ]).then(([migRes, setRes, envRes]) => {
      setMigrations(migRes?.migrations || []);
      if (setRes) setSysStatus(setRes);
      if (envRes) setEnvStatus(envRes);
    });
  }, []);

  const handleSave = async () => {
    setStatusMsg(null);
    try {
      await onSaveSettings({
        rewardConfig: rc,
        dqnConfig: dqn,
        simulationSpeedMs: speed,
      });
      setStatusMsg({ type: 'success', text: 'System settings saved and applied.' });
    } catch (err: any) {
      if (err?.status === 401 && onRequireAdmin) onRequireAdmin();
      setStatusMsg({ type: 'error', text: err?.message || 'Failed to save settings.' });
    }
  };

  const handleDownloadBackup = async () => {
    setStatusMsg(null);
    try {
      const res = await fetch('/api/system/backup', { credentials: 'include' });
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setStatusMsg({ type: 'error', text: 'Administrator login required to export SQLite database backup.' });
        return;
      }
      if (!res.ok) {
        setStatusMsg({ type: 'error', text: 'Failed to export database backup.' });
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `ddos-sentinel-backup-${Date.now()}.sqlite`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err: any) {
      setStatusMsg({ type: 'error', text: err?.message || 'Backup error.' });
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white tracking-tight flex items-center gap-2">
            <Sliders className="w-5 h-5 text-cyan-400" />
            <span>System Settings, RL Hyperparameters &amp; Backups</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Configure 21-feature Double-DQN parameters, bounded adaptive reward rules, SQLite migrations, and full project exports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleDownloadBackup}
            className="flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg"
          >
            <Database className="w-3.5 h-3.5 text-cyan-400" /> DB Backup
          </button>
          <a
            href="/api/system/export-zip"
            className="flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg"
          >
            <Archive className="w-3.5 h-3.5 text-emerald-400" /> Download Project ZIP
          </a>
          <button
            onClick={onResetDefaults}
            className="flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-400 hover:text-rose-400 bg-slate-950 border border-slate-800 rounded-lg"
          >
            <RotateCcw className="w-3.5 h-3.5" /> Defaults
          </button>
          <button
            onClick={handleSave}
            className="flex items-center gap-1.5 px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs rounded-lg"
          >
            <Save className="w-3.5 h-3.5" /> Apply Settings
          </button>
        </div>
      </div>

      {statusMsg && (
        <div
          className={`p-3 rounded-lg border text-xs ${
            statusMsg.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
              : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
          }`}
        >
          {statusMsg.text}
        </div>
      )}

      {/* Reward Configuration & Adaptive Engine */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Flame className="w-4 h-4 text-amber-400" />
            <span>Consequence Reward &amp; Penalty Matrix</span>
          </h2>
          <div className="space-y-4 text-xs">
            <div>
              <div className="flex justify-between text-slate-400 mb-1">
                <span>R(TP): Correct DDoS Detection</span>
                <span className="font-mono text-emerald-400 font-bold">+{rc.rewardTP} pts</span>
              </div>
              <input type="range" min={1} max={30} value={rc.rewardTP} onChange={(e) => setRc({ ...rc, rewardTP: parseInt(e.target.value) })} className="w-full accent-emerald-500" />
            </div>
            <div>
              <div className="flex justify-between text-slate-400 mb-1">
                <span>R(TN): Correct Benign Pass</span>
                <span className="font-mono text-emerald-400 font-bold">+{rc.rewardTN} pts</span>
              </div>
              <input type="range" min={1} max={20} value={rc.rewardTN} onChange={(e) => setRc({ ...rc, rewardTN: parseInt(e.target.value) })} className="w-full accent-emerald-500" />
            </div>
            <div>
              <div className="flex justify-between text-slate-400 mb-1">
                <span>P(FP): False Positive (Unnecessary Block)</span>
                <span className="font-mono text-rose-400 font-bold">{rc.penaltyFP} pts</span>
              </div>
              <input type="range" min={-30} max={-1} value={rc.penaltyFP} onChange={(e) => setRc({ ...rc, penaltyFP: parseInt(e.target.value) })} className="w-full accent-rose-500" />
            </div>
            <div>
              <div className="flex justify-between text-slate-400 mb-1">
                <span>P(FN): False Negative (Missed Attack)</span>
                <span className="font-mono text-rose-500 font-bold">{rc.penaltyFN} pts</span>
              </div>
              <input type="range" min={-50} max={-5} value={rc.penaltyFN} onChange={(e) => setRc({ ...rc, penaltyFN: parseInt(e.target.value) })} className="w-full accent-rose-500" />
            </div>
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              <span>Bounded Adaptive Feedback &amp; Env Integration</span>
            </h2>
            <label className="relative inline-flex items-center cursor-pointer">
              <input
                type="checkbox"
                checked={rc.adaptiveEnabled}
                onChange={(e) => setRc({ ...rc, adaptiveEnabled: e.target.checked })}
                className="sr-only peer"
              />
              <div className="w-9 h-5 bg-slate-800 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-cyan-500" />
            </label>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div>
              <label className="text-slate-400 block mb-1">Observation Window</label>
              <input type="number" value={rc.adaptiveWindowSize} onChange={(e) => setRc({ ...rc, adaptiveWindowSize: parseInt(e.target.value) || 40 })} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">FN Rate Threshold</label>
              <input type="number" step="0.01" value={rc.fnThreshold} onChange={(e) => setRc({ ...rc, fnThreshold: parseFloat(e.target.value) || 0.12 })} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
            </div>
          </div>

          <div className="p-3 bg-slate-950 rounded border border-slate-800 text-xs font-mono space-y-1.5">
            <div className="flex justify-between">
              <span className="text-slate-400">AbuseIPDB Credentials (.env):</span>
              <span className={sysStatus?.abuseIpDbConfigured ? 'text-emerald-400' : 'text-slate-400'}>
                {sysStatus?.abuseIpDbConfigured ? 'CONFIGURED SERVER-SIDE' : 'NOT SET (OPTIONAL)'}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">OS Firewall Gate (.env):</span>
              <span className={sysStatus?.firewallStatus?.osControlEnvEnabled ? 'text-amber-300' : 'text-emerald-400'}>
                {sysStatus?.firewallStatus?.osControlEnvEnabled ? 'ENABLED' : 'SAFE DISABLED'}
              </span>
            </div>
            <div className="text-[11px] text-slate-500 font-sans pt-1 border-t border-slate-800 flex items-start gap-1.5">
              <Info className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
              <span>API keys and administrator passcodes are managed strictly via server `.env` variables and never exposed in browser code.</span>
            </div>
          </div>
        </div>
      </div>

      {/* DQN Hyperparameters */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
          Double-DQN Architecture (21 State Inputs · 5 Defense Actions)
        </h2>
        <div className="grid grid-cols-2 md:grid-cols-6 gap-3 text-xs font-mono">
          <div>
            <label className="text-slate-400 block mb-1">State Dim</label>
            <input type="number" value={dqn.stateDim} disabled className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded text-slate-400" />
          </div>
          <div>
            <label className="text-slate-400 block mb-1">Action Dim</label>
            <input type="number" value={dqn.actionDim} disabled className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded text-slate-400" />
          </div>
          <div>
            <label className="text-slate-400 block mb-1">Learning Rate</label>
            <input type="number" step="0.0005" value={dqn.learningRate} onChange={(e) => setDqn({ ...dqn, learningRate: parseFloat(e.target.value) || 0.001 })} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
          </div>
          <div>
            <label className="text-slate-400 block mb-1">Gamma (γ)</label>
            <input type="number" step="0.01" value={dqn.gamma} onChange={(e) => setDqn({ ...dqn, gamma: parseFloat(e.target.value) || 0.95 })} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
          </div>
          <div>
            <label className="text-slate-400 block mb-1">Batch Size</label>
            <input type="number" value={dqn.batchSize} onChange={(e) => setDqn({ ...dqn, batchSize: parseInt(e.target.value) || 32 })} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
          </div>
          <div>
            <label className="text-slate-400 block mb-1">Replay Speed (ms)</label>
            <input type="number" min={100} max={2000} value={speed} onChange={(e) => setSpeed(parseInt(e.target.value) || 400)} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
          </div>
        </div>
      </div>

      {/* Environment Validation & Feature Readiness Matrix */}
      {envStatus && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Environment Validation &amp; Feature Capability Matrix (.env)
            </h2>
            <span className="text-[11px] font-mono text-slate-400">
              GeoIP Endpoint: <span className={envStatus.geoIpProviderValid ? 'text-emerald-400' : 'text-rose-400'}>{envStatus.geoIpProviderUrl}</span>
            </span>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs font-mono">
            <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
              <div className="text-slate-500 text-[10px]">ABUSEIPDB_API_KEY</div>
              <div className={envStatus.abuseIpDbConfigured ? 'text-emerald-400 font-bold' : 'text-amber-300'}>
                {envStatus.abuseIpDbConfigured ? 'CONFIGURED' : 'NOT SET'}
              </div>
            </div>
            <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
              <div className="text-slate-500 text-[10px]">GEOIP_PROVIDER_URL</div>
              <div className={envStatus.geoIpProviderValid ? 'text-emerald-400 font-bold' : 'text-rose-400 font-bold'}>
                {envStatus.geoIpProviderValid ? 'VALID URL' : 'INVALID (FALLBACK)'}
              </div>
            </div>
            <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
              <div className="text-slate-500 text-[10px]">GEOIP_API_TOKEN</div>
              <div className={envStatus.geoIpTokenConfigured ? 'text-emerald-400 font-bold' : 'text-slate-400'}>
                {envStatus.geoIpTokenConfigured ? 'CONFIGURED' : 'OPTIONAL'}
              </div>
            </div>
            <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
              <div className="text-slate-500 text-[10px]">THREAT_INTEL_API_KEY</div>
              <div className={envStatus.threatIntelKeyConfigured ? 'text-emerald-400 font-bold' : 'text-slate-400'}>
                {envStatus.threatIntelKeyConfigured ? 'CONFIGURED' : 'OPTIONAL'}
              </div>
            </div>
            <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
              <div className="text-slate-500 text-[10px]">OS_FIREWALL_CONTROL</div>
              <div className={envStatus.osFirewallControlEnabled ? 'text-amber-300 font-bold' : 'text-emerald-400 font-bold'}>
                {envStatus.osFirewallControlEnabled ? 'ENABLED' : 'SAFE DISABLED'}
              </div>
            </div>
          </div>

          {envStatus.warnings && envStatus.warnings.length > 0 && (
            <div className="p-3 bg-amber-950/30 border border-amber-500/30 rounded text-xs text-amber-200 space-y-1">
              {envStatus.warnings.map((w: string, i: number) => (
                <div key={i}>• {w}</div>
              ))}
            </div>
          )}

          <div className="overflow-x-auto border border-slate-800 rounded">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase font-mono border-b border-slate-800">
                <tr>
                  <th className="px-3 py-2">Module / Capability</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">Dependency</th>
                  <th className="px-3 py-2">Honest Scope Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {(envStatus.capabilities || []).map((cap: any, idx: number) => (
                  <tr key={idx} className="hover:bg-slate-800/30">
                    <td className="px-3 py-2 font-semibold text-slate-200">{cap.feature}</td>
                    <td className="px-3 py-2 font-mono">
                      <span
                        className={
                          cap.status === 'FULLY_IMPLEMENTED'
                            ? 'text-emerald-400'
                            : cap.status === 'PARTIALLY_IMPLEMENTED'
                            ? 'text-amber-300'
                            : 'text-rose-300'
                        }
                      >
                        {cap.status}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-cyan-300">{cap.dependency}</td>
                    <td className="px-3 py-2 text-slate-400">{cap.notes}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Schema Migrations & Adjustment Log */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            SQLite Schema Migrations ({migrations.length})
          </h2>
          <div className="space-y-1.5 max-h-40 overflow-y-auto font-mono text-xs">
            {migrations.map((m) => (
              <div key={m.id} className="flex items-center justify-between p-2 bg-slate-950 rounded border border-slate-800">
                <span className="text-cyan-300 font-bold">{m.id}</span>
                <span className="text-slate-300 font-sans truncate mx-2">{m.description}</span>
                <span className="text-slate-500 text-[10px]">{new Date(m.appliedAt).toLocaleDateString()}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Adaptive Penalty Audit Log
          </h2>
          <div className="bg-slate-950 p-3 rounded border border-slate-800 font-mono text-xs max-h-40 overflow-y-auto space-y-1">
            {!adaptiveTelemetry?.adjustmentLog || adaptiveTelemetry.adjustmentLog.length === 0 ? (
              <span className="text-slate-500">No penalty adjustments triggered yet.</span>
            ) : (
              adaptiveTelemetry.adjustmentLog.map((log: string, idx: number) => (
                <div key={idx} className="text-cyan-300">{log}</div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
