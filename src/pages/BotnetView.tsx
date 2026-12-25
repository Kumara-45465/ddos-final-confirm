import React, { useEffect, useState } from 'react';
import { Network, Activity, AlertTriangle, CheckCircle2 } from 'lucide-react';
import { BotnetAnalysisResult } from '../ml/types.ts';

export const BotnetView: React.FC = () => {
  const [srcIp, setSrcIp] = useState('10.0.2.45');
  const [dstIp, setDstIp] = useState('198.51.100.250');
  const [dstPort, setDstPort] = useState(4444);
  const [timestampsInput, setTimestampsInput] = useState('60, 120, 181, 240, 300, 361');
  const [peerHostsCount, setPeerHostsCount] = useState(1);
  const [result, setResult] = useState<BotnetAnalysisResult | null>(null);
  const [events, setEvents] = useState<BotnetAnalysisResult[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadEvents = async () => {
    try {
      const res = await fetch('/api/security/botnet/events');
      if (res.ok) {
        const d = await res.json();
        setEvents(d.events || []);
      }
    } catch {}
  };

  useEffect(() => {
    loadEvents();
  }, []);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const timestampsSec = timestampsInput
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isFinite(n));
    try {
      const res = await fetch('/api/security/botnet/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ srcIp, dstIp, dstPort, timestampsSec, peerHostsCount }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || 'Botnet analysis failed.');
        return;
      }
      setResult(data);
      await loadEvents();
    } catch (err: any) {
      setErrorMsg(err?.message || 'Error running botnet analysis.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5">
        <h1 className="text-base font-bold text-white flex items-center gap-2">
          <Network className="w-5 h-5 text-rose-400" />
          <span>Botnet Command-and-Control &amp; Periodic Beaconing Detection</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Evaluates callback interval coefficient-of-variation (CV), synchronized multi-host swarm activity, known C2 ports, and malicious infrastructure IOCs.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleAnalyze} className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Periodic Beaconing &amp; Swarm Analyzer
          </h2>
          <div className="grid grid-cols-2 gap-3 font-mono">
            <div>
              <label className="text-slate-400 block mb-1">Internal Source IP</label>
              <input
                type="text"
                value={srcIp}
                onChange={(e) => setSrcIp(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-cyan-300"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Destination IP</label>
              <input
                type="text"
                value={dstIp}
                onChange={(e) => setDstIp(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-rose-300"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Destination Port</label>
              <input
                type="number"
                value={dstPort}
                onChange={(e) => setDstPort(Number(e.target.value) || 443)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Synchronized Peer Hosts</label>
              <input
                type="number"
                min={1}
                value={peerHostsCount}
                onChange={(e) => setPeerHostsCount(Number(e.target.value) || 1)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
          </div>

          <div>
            <label className="text-slate-400 block mb-1">Callback Timestamps in Seconds (minimum 4 for jitter CV)</label>
            <input
              type="text"
              value={timestampsInput}
              onChange={(e) => setTimestampsInput(e.target.value)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded font-mono text-slate-200"
            />
          </div>
          {errorMsg && <div className="text-rose-400">{errorMsg}</div>}
          <button
            type="submit"
            className="px-4 py-2 bg-rose-500 hover:bg-rose-400 text-slate-950 font-bold rounded-lg inline-flex items-center gap-1.5"
          >
            <Activity className="w-3.5 h-3.5" /> Analyze Beaconing Pattern
          </button>
        </form>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Beaconing Telemetry Result</h2>
          {!result ? (
            <div className="py-10 text-center text-xs text-slate-500">
              Submit callback timestamps to measure interval jitter CV and C2 correlation.
            </div>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between p-3 bg-slate-950 rounded border border-slate-800">
                <div className="flex items-center gap-2">
                  {result.patternType === 'NORMAL_TRAFFIC' ? (
                    <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                  ) : (
                    <AlertTriangle className="w-5 h-5 text-rose-400" />
                  )}
                  <span className="font-mono font-bold text-white">{result.patternType}</span>
                </div>
                <span className="font-mono tabular-nums text-amber-300">
                  Confidence: {(result.confidence * 100).toFixed(0)}%
                </span>
              </div>

              <div className="grid grid-cols-3 gap-2 font-mono text-center">
                <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500">Mean Interval</div>
                  <div className="text-slate-200 font-bold tabular-nums">
                    {result.meanIntervalSec !== null ? `${result.meanIntervalSec}s` : 'N/A'}
                  </div>
                </div>
                <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500">Jitter CV</div>
                  <div className="text-cyan-300 font-bold tabular-nums">
                    {result.jitterCv !== null ? result.jitterCv : 'N/A'}
                  </div>
                </div>
                <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500">Samples</div>
                  <div className="text-slate-200 font-bold tabular-nums">{result.sampleCount}</div>
                </div>
              </div>

              <div className="space-y-1.5">
                {result.evidence.map((ev, i) => (
                  <div key={i} className="p-2.5 bg-slate-950 rounded border border-slate-800 text-slate-300">
                    {ev}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-300">
          Botnet &amp; Beaconing Alerts ({events.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="px-4 py-2">Time</th>
                <th className="px-4 py-2">Source → Destination</th>
                <th className="px-4 py-2">Pattern</th>
                <th className="px-4 py-2">Jitter CV</th>
                <th className="px-4 py-2">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-slate-500 font-sans">
                    No botnet beaconing detections logged yet.
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-slate-400 tabular-nums">{new Date(ev.timestamp).toLocaleTimeString()}</td>
                    <td className="px-4 py-2 text-cyan-300">
                      {ev.srcIp} → {ev.dstIp}:{ev.dstPort}
                    </td>
                    <td className="px-4 py-2 text-rose-400 font-bold">{ev.patternType}</td>
                    <td className="px-4 py-2 tabular-nums text-slate-300">{ev.jitterCv ?? 'N/A'}</td>
                    <td className="px-4 py-2 font-sans text-slate-300">{ev.evidence[0]}</td>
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
