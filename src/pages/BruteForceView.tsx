import React, { useEffect, useState } from 'react';
import { KeyRound, ShieldCheck, Save, Clock, AlertTriangle } from 'lucide-react';
import { BruteForceConfig, BruteForceEvent } from '../ml/types.ts';

interface BruteForceViewProps {
  onRequireAdmin?: () => void;
}

export const BruteForceView: React.FC<BruteForceViewProps> = ({ onRequireAdmin }) => {
  const [config, setConfig] = useState<BruteForceConfig>({
    maxFailedAttempts: 5,
    windowSeconds: 300,
    cooldownMinutes: 15,
    protectLegitimateUsers: true,
  });
  const [events, setEvents] = useState<BruteForceEvent[]>([]);
  const [cooldowns, setCooldowns] = useState<{ srcIp: string; targetUsername: string; expiresAt: number; reason: string }[]>([]);

  const [testIp, setTestIp] = useState('203.0.113.44');
  const [testUser, setTestUser] = useState('admin');
  const [testCount, setTestCount] = useState(6);
  const [banner, setBanner] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadStatus = async () => {
    try {
      const res = await fetch('/api/security/bruteforce/status');
      if (res.ok) {
        const d = await res.json();
        if (d.config) setConfig(d.config);
        setCooldowns(d.activeCooldowns || []);
        setEvents(d.events || []);
      }
    } catch {}
  };

  useEffect(() => {
    loadStatus();
    const id = setInterval(loadStatus, 4000);
    return () => clearInterval(id);
  }, []);

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setBanner(null);
    try {
      const res = await fetch('/api/security/bruteforce/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(config),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBanner({ type: 'error', text: data.error || 'Administrator sign-in required.' });
        return;
      }
      setBanner({ type: 'success', text: 'Brute-force rate-limit & cooldown policy updated.' });
      await loadStatus();
    } catch {}
  };

  const handleAnalyzeBatch = async (e: React.FormEvent) => {
    e.preventDefault();
    setBanner(null);
    const attempts = Array.from({ length: Math.max(1, Math.min(25, testCount)) }, (_, i) => ({
      srcIp: testIp.trim(),
      username: testUser.trim(),
      success: false,
      timestamp: Date.now() + i * 200,
    }));
    try {
      const res = await fetch('/api/security/bruteforce/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ attempts }),
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner({ type: 'error', text: data.error || 'Analysis failed.' });
        return;
      }
      setBanner({
        type: 'success',
        text: `Processed ${attempts.length} auth log events (${data.detectedCount} alert(s) triggered).`,
      });
      await loadStatus();
    } catch {}
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5">
        <h1 className="text-base font-bold text-white flex items-center gap-2">
          <KeyRound className="w-5 h-5 text-amber-400" />
          <span>Brute-Force &amp; Credential Stuffing Detection</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Monitors live authentication failures and auth-log bursts with configurable rate limits, temporary cooldowns, and legitimate-user protection.
        </p>
      </div>

      {banner && (
        <div
          className={`p-3 rounded-lg border text-xs ${
            banner.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
              : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
          }`}
        >
          {banner.text}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleSaveConfig} className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Rate-Limit &amp; Cooldown Policy (Admin)
          </h2>
          <div className="grid grid-cols-3 gap-3 font-mono">
            <div>
              <label className="text-slate-400 block mb-1">Max Failures</label>
              <input
                type="number"
                min={3}
                max={50}
                value={config.maxFailedAttempts}
                onChange={(e) => setConfig({ ...config, maxFailedAttempts: Number(e.target.value) || 5 })}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Window (sec)</label>
              <input
                type="number"
                min={30}
                max={3600}
                value={config.windowSeconds}
                onChange={(e) => setConfig({ ...config, windowSeconds: Number(e.target.value) || 300 })}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Cooldown (min)</label>
              <input
                type="number"
                min={1}
                max={180}
                value={config.cooldownMinutes}
                onChange={(e) => setConfig({ ...config, cooldownMinutes: Number(e.target.value) || 15 })}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
          </div>

          <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={config.protectLegitimateUsers}
              onChange={(e) => setConfig({ ...config, protectLegitimateUsers: e.target.checked })}
              className="accent-emerald-500"
            />
            <span className="flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Protect whitelisted &amp; recently verified legitimate users from accidental blocking
            </span>
          </label>

          <button
            type="submit"
            className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold rounded-lg inline-flex items-center gap-1.5"
          >
            <Save className="w-3.5 h-3.5" /> Save Rate-Limit Policy
          </button>
        </form>

        <form onSubmit={handleAnalyzeBatch} className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Test Auth-Log Pattern Analyzer
          </h2>
          <div className="grid grid-cols-3 gap-3 font-mono">
            <div>
              <label className="text-slate-400 block mb-1">Source IP</label>
              <input
                type="text"
                value={testIp}
                onChange={(e) => setTestIp(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-cyan-300"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Target Account</label>
              <input
                type="text"
                value={testUser}
                onChange={(e) => setTestUser(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Failed Attempts</label>
              <input
                type="number"
                min={1}
                max={25}
                value={testCount}
                onChange={(e) => setTestCount(Number(e.target.value) || 6)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
          </div>
          <button
            type="submit"
            className="px-4 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold rounded-lg inline-flex items-center gap-1.5"
          >
            <AlertTriangle className="w-3.5 h-3.5" /> Analyze Auth Sequence
          </button>

          {cooldowns.length > 0 && (
            <div className="pt-2 border-t border-slate-800 space-y-1.5">
              <div className="text-[11px] font-semibold uppercase text-amber-300">Active Cooldowns ({cooldowns.length})</div>
              {cooldowns.map((c) => (
                <div key={c.srcIp} className="p-2 bg-slate-950 rounded border border-amber-500/30 font-mono text-[11px] flex justify-between">
                  <span className="text-cyan-300">{c.srcIp} ({c.targetUsername})</span>
                  <span className="text-amber-300 flex items-center gap-1">
                    <Clock className="w-3 h-3" /> Until {new Date(c.expiresAt).toLocaleTimeString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </form>
      </div>

      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-300">
          Brute-Force Detection Log ({events.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="px-4 py-2">Time</th>
                <th className="px-4 py-2">Source IP</th>
                <th className="px-4 py-2">Target</th>
                <th className="px-4 py-2">Pattern</th>
                <th className="px-4 py-2">Failures</th>
                <th className="px-4 py-2">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-500 font-sans">
                    No brute-force patterns recorded yet.
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-slate-400 tabular-nums">{new Date(ev.timestamp).toLocaleTimeString()}</td>
                    <td className="px-4 py-2 text-cyan-300 font-bold">{ev.srcIp}</td>
                    <td className="px-4 py-2 text-slate-200">{ev.targetUsername}</td>
                    <td className="px-4 py-2 text-amber-300">{ev.patternType}</td>
                    <td className="px-4 py-2 tabular-nums text-rose-400">{ev.failedAttempts}</td>
                    <td className="px-4 py-2 font-sans text-slate-300">{ev.evidence}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
