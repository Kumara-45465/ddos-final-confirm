import React, { useEffect, useState } from 'react';
import { Radar, AlertTriangle, ShieldAlert, CheckCircle2, Info } from 'lucide-react';
import { SpoofingAnalysisResult } from '../ml/types.ts';

export const IpSpoofingView: React.FC = () => {
  const [srcIp, setSrcIp] = useState('192.168.1.50');
  const [packetTtl, setPacketTtl] = useState('12');
  const [expectedTtl, setExpectedTtl] = useState('64');
  const [interfaceContext, setInterfaceContext] = useState<'EXTERNAL_WAN' | 'INTERNAL_LAN' | 'UNKNOWN'>('EXTERNAL_WAN');
  const [forwardedChain, setForwardedChain] = useState('');
  const [result, setResult] = useState<SpoofingAnalysisResult | null>(null);
  const [events, setEvents] = useState<SpoofingAnalysisResult[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadEvents = async () => {
    try {
      const res = await fetch('/api/security/spoofing/events');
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
    try {
      const chain = forwardedChain
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch('/api/security/spoofing/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          srcIp,
          packetTtl: packetTtl === '' ? undefined : Number(packetTtl),
          expectedTtl: expectedTtl === '' ? undefined : Number(expectedTtl),
          interfaceContext,
          forwardedChain: chain.length > 0 ? chain : undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || 'Spoofing analysis failed.');
        return;
      }
      setResult(data);
      await loadEvents();
    } catch (err: any) {
      setErrorMsg(err?.message || 'Error executing spoofing check.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5">
        <h1 className="text-base font-bold text-white flex items-center gap-2">
          <Radar className="w-5 h-5 text-amber-400" />
          <span>IP Spoofing &amp; Bogon / TTL Anomaly Detection</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Detects martian/non-sourceable ranges, external-WAN private IP contradictions (uRPF), and TTL hop mismatches, strictly separating suspected from confirmed spoofing.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleAnalyze} className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Packet &amp; Source Header Inspector
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 font-mono">
            <div>
              <label className="text-slate-400 block mb-1">Source IP</label>
              <input
                type="text"
                value={srcIp}
                onChange={(e) => setSrcIp(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-cyan-300"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Ingress Boundary</label>
              <select
                value={interfaceContext}
                onChange={(e) => setInterfaceContext(e.target.value as any)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              >
                <option value="EXTERNAL_WAN">EXTERNAL_WAN (uRPF Check)</option>
                <option value="INTERNAL_LAN">INTERNAL_LAN</option>
                <option value="UNKNOWN">UNKNOWN (No Capture Context)</option>
              </select>
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Observed Packet TTL (Optional)</label>
              <input
                type="number"
                value={packetTtl}
                onChange={(e) => setPacketTtl(e.target.value)}
                placeholder="e.g. 12"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Expected Path TTL (Optional)</label>
              <input
                type="number"
                value={expectedTtl}
                onChange={(e) => setExpectedTtl(e.target.value)}
                placeholder="e.g. 64"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
          </div>

          <div>
            <label className="text-slate-400 block mb-1">X-Forwarded-For Hop Chain (Optional comma-separated)</label>
            <input
              type="text"
              value={forwardedChain}
              onChange={(e) => setForwardedChain(e.target.value)}
              placeholder="e.g. 203.0.113.10, 198.51.100.4"
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded font-mono text-slate-200"
            />
          </div>

          {errorMsg && <div className="text-rose-400">{errorMsg}</div>}

          <div className="flex flex-wrap gap-2">
            <button
              type="submit"
              className="px-4 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold rounded-lg"
            >
              Analyze Spoofing Risk
            </button>
            <button
              type="button"
              onClick={() => {
                setSrcIp('8.8.8.8');
                setPacketTtl('56');
                setExpectedTtl('64');
                setInterfaceContext('EXTERNAL_WAN');
                setForwardedChain('');
              }}
              className="px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg"
            >
              Load Normal Public Example
            </button>
          </div>

          <div className="p-3 bg-slate-950 rounded border border-slate-800 text-[11px] text-slate-400 flex items-start gap-2">
            <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <span>
              Full wire-level spoofing verification requires raw packet capture (TTL, IP ID, uRPF) or router NetFlow headers. When packet headers are absent, the engine reports INSUFFICIENT_PACKET_DATA rather than guessing.
            </span>
          </div>
        </form>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Spoofing Assessment Result
          </h2>
          {!result ? (
            <div className="py-12 text-center text-xs text-slate-500">
              Run the analyzer to inspect bogon range validation, TTL deviations, and suspected vs. confirmed spoofing classifications.
            </div>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between p-3 bg-slate-950 rounded border border-slate-800">
                <div className="flex items-center gap-2">
                  {result.verdict === 'CONFIRMED_SPOOFING' ? (
                    <ShieldAlert className="w-5 h-5 text-rose-400" />
                  ) : result.verdict === 'SUSPECTED_SPOOFING' ? (
                    <AlertTriangle className="w-5 h-5 text-amber-400" />
                  ) : (
                    <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                  )}
                  <span className="font-mono font-bold text-white">{result.verdict}</span>
                </div>
                <span className="font-mono tabular-nums text-cyan-300">
                  Confidence: {(result.confidence * 100).toFixed(0)}% · Action: {result.recommendedAction}
                </span>
              </div>

              <div className="space-y-1.5">
                {result.reasons.map((r, idx) => (
                  <div key={idx} className="p-2.5 bg-slate-950 rounded border border-slate-800 text-slate-300">
                    {r}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* History Ledger */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-300">
          Recent Spoofing Evaluations ({events.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="px-4 py-2">Time</th>
                <th className="px-4 py-2">Source IP</th>
                <th className="px-4 py-2">Verdict</th>
                <th className="px-4 py-2">TTL / Context</th>
                <th className="px-4 py-2">Primary Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-slate-500 font-sans">
                    No spoofing analyses executed yet.
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-slate-400 tabular-nums">{new Date(ev.timestamp).toLocaleTimeString()}</td>
                    <td className="px-4 py-2 text-cyan-300">{ev.srcIp}</td>
                    <td className="px-4 py-2 font-bold text-amber-300">{ev.verdict}</td>
                    <td className="px-4 py-2 text-slate-400">
                      {ev.packetTtl ?? 'N/A'} / {ev.interfaceContext}
                    </td>
                    <td className="px-4 py-2 font-sans text-slate-300">{ev.reasons[0]}</td>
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
